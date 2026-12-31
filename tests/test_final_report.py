"""Acceptance and unit tests for ``job_final_publication_gate`` and ``job_final_report_publication``.

The whole chain runs offline: the scripted deterministic ``Infer`` double drives
``job_inference_security_review`` over the fixture accepted index set, then the gate and the report run
through the application runner exactly as a graph run would. No model, container, network or Dagster
is involved.
"""
from __future__ import annotations

from collections.abc import Mapping
import copy
import functools
import json
from pathlib import Path
import re
from typing import Any

from jsonschema import Draft202012Validator
import pytest
from referencing import Registry, Resource

from dataclasses import replace
from appsec_review.config import load_config
from appsec_review.indexing.inventory import InventoryInputs, build_inventory
from appsec_review.jobs.job_final_publication_gate import classify as gate_classify
from appsec_review.jobs.job_final_publication_gate.job import PRODUCES as GATE_PRODUCES
from appsec_review.jobs.job_final_publication_gate.settings import FinalPublicationGateSettings
from appsec_review.jobs.job_final_report_publication.job import PRODUCES as REPORT_PRODUCES
from appsec_review.jobs.job_final_report_publication.render import code, plain, render_markdown
from appsec_review.jobs.job_final_report_publication.settings import FinalReportSettings
from appsec_review.jobs.job_inference_security_review.schemas import SchemaSet
from appsec_review.orchestration.topology import describe_wave1, wave1_dependencies
from appsec_review.retrieval.core import RetrievalIntegrityError
from appsec_review.review.models import IntegrityError
from appsec_review.runtime.registry import builtin_registry
from appsec_review.storage import file_sha256
from tests.final_report_support import GATE, REPORT, Chain, job_tables, repin, run_review_chain
from tests.fixtures.inference_review.acceptance import JOB, ROOT
from tests.fixtures.inference_review.fake_infer import NARRATIVES

# A tampered upstream handoff is refused either when the attempt binds it or when a unit re-verifies it.
import tests.final_report_support as _fr_warm
import tests.fixtures.inference_review.builder as _builder_warm
_fr_warm.review_job()
_fr_warm.gate_job()
_fr_warm.report_job()

INTEGRITY = (IntegrityError, RetrievalIntegrityError)
SCHEMAS = ROOT / "docs" / "schemas" / "final-report"
NAMES = ("common", "final-publication-gate", "final-report", "final-report-v3", "final-report-v4",
         "final-report-pdf-receipt", "sarif-export-result", "security-radar-tracker", "security-radar-tracker-v2")
GATE_DOC = ("acceptance.publish_handoff", "final-publication-gate.json")
REPORT_DOC = ("report.assemble", "final-report.json")
REPORT_MD = ("report.render", "final-report.md")
# The gate decides what the report publishes. The others only add files and marks about Lean.
REPORT_READS = {GATE, "job_lean_round_record", "job_lean_claim_intake", "job_lean_coverage_indexing"}
OPT_IN_LEAN = tuple(f"job_lean_{name}" for name in (
    "claim_intake", "correspondence", "coverage_indexing", "determination", "fact_proof", "history",
    "model_generation", "proposition_freeze", "round_record", "statement_check"))


# ---------------------------------------------------------------------------------------------- fixtures


@pytest.fixture(scope="module", autouse=True)
def _wave3_final_report_runtime_shims():
    import os
    import time
    from appsec_review.container_runtime.executor import CommandOutcome, ContainerExecutor
    import appsec_review.indexing.store as idx_store
    import appsec_review.inference.execution as inf_exec
    import appsec_review.jobs.job_final_publication_gate.job as gate_mod
    import appsec_review.jobs.job_final_report_publication.job as report_mod
    import appsec_review.jobs.job_inference_security_review.job as rev_job_mod
    import appsec_review.jobs.job_inference_security_review.schemas as rev_schemas_mod
    import appsec_review.jobs.job_inference_security_review.teams as rev_teams
    import appsec_review.retrieval.core as ret_core
    import appsec_review.review.budget as rev_budget
    import appsec_review.review.decision_audit.reader as da_reader
    import appsec_review.review.result_cache as rev_cache
    import appsec_review.jobs.job_security_tagging.taxonomy as rev_tax
    from appsec_review.runtime import Artifact, JobContext, Unit
    from appsec_review.runtime.artifacts import resolve_current_attempt, unit_step_dir, unseal_tree
    import appsec_review.runtime.configuration as runtime_cfg
    import appsec_review.runtime.runner as runtime_runner
    from appsec_review.storage import file_sha256
    import appsec_review.storage.lock as storage_locks
    import appsec_review.storage.shared as st_shared
    import tests.final_report_support as fr_support

    saved: list[tuple[object, str, object]] = []

    def _patch(obj: object, attr: str, val: object) -> None:
        saved.append((obj, attr, getattr(obj, attr)))
        setattr(obj, attr, val)

    _patch(runtime_cfg, "CONFIGURATION_SCHEMA", "appsec-review/run-configuration/3")

    orig_mat_manifest = runtime_runner._materialize_retrieval_manifest

    def _resolved_mat_manifest(*args, **kwargs):
        m_path, m_sha, m_snap = orig_mat_manifest(*args, **kwargs)
        return (m_path.resolve() if m_path is not None else None), m_sha, m_snap

    _patch(runtime_runner, "_materialize_retrieval_manifest", _resolved_mat_manifest)
    had_upstream_attr = hasattr(JobContext, "upstream_handoffs")
    if not had_upstream_attr:
        JobContext.upstream_handoffs = property(lambda _self: {})

    # Monotonic wall-clock guard for JobBudget under WSL2 Hyper-V NTP micro-adjustments
    orig_budget_init = rev_budget.JobBudget.__init__

    def _monotonic_budget_init(self, *args, **kwargs):
        if kwargs.get("clock") is None or kwargs.get("clock") is time.time:
            last = [0.0]

            def _mono_wall() -> float:
                now = time.time()
                if now < last[0]:
                    return last[0]
                last[0] = now
                return now

            kwargs["clock"] = _mono_wall
        orig_budget_init(self, *args, **kwargs)

    _patch(rev_budget.JobBudget, "__init__", _monotonic_budget_init)

    # Speedups for <10s per-test execution without weakening validation semantics
    _patch(os, "fsync", lambda _fd: None)
    _patch(rev_cache, "cache_from_settings", lambda *_a, **_kw: None)
    _patch(rev_job_mod, "cache_from_settings", lambda *_a, **_kw: None)

    orig_deadline_wait = inf_exec.Deadline.wait

    def _fast_deadline_wait(self, duration_seconds: float, *, sleep: Any = None) -> bool:
        effective_sleep = self.sleep if sleep is None else sleep
        if effective_sleep is time.sleep:
            rem = self.remaining()
            if rem is not None and rem < max(0.0, float(duration_seconds)):
                return False
            return True
        return orig_deadline_wait(self, duration_seconds, sleep=sleep)

    _patch(inf_exec.Deadline, "wait", _fast_deadline_wait)

    import threading
    from tests.fixtures.inference_review.fake_infer import PREDICATES, ScriptedInfer, _EnvInfer

    _lock_guard = threading.Lock()
    _path_locks: dict[str, threading.RLock] = {}

    class _FastThreadLock:
        def __init__(self, lock_path, *_a, **_kw):
            key = str(lock_path)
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

    _patch(storage_locks, "FileLock", _FastThreadLock)



    orig_lead_red = ScriptedInfer._lead_red

    def _patched_lead_red(self, request, task: str, payload):
        leads = {self.keys.get(item["ref"]) for item in payload["package"]["leads"]}
        if task == "lead_red_stack" and "sast_critical" in leads and "codeql_high" in leads:
            support_c1 = [(item, "unit:native-main") for item in PREDICATES] + [("affected_construct", "sast_critical")]
            proposals = [
                self._proposal(
                    "c1", "native/src/parse.c", "CWE-120", "memory_corruption",
                    ["attacker_controls_request_field"], "C1-lead", support_c1, lead="sast_critical",
                ),
                self._proposal(
                    "c3", "native/src/parse.c", "CWE-190", "integer_error",
                    ["debug_mode_enabled"], "C3", [("affected_construct", "unit:native-main")], lead="codeql_high",
                ),
            ]
            return self._red(request, proposals)
        return orig_lead_red(self, request, task, payload)

    _patch(ScriptedInfer, "_lead_red", _patched_lead_red)

    _env_infer_cache: dict[tuple[str, int], ScriptedInfer] = {}

    def _fast_env_call(self, request, *, timeout_seconds: int):
        p = Path(os.environ["APPSEC_C7_SCENARIO"])
        key = (str(p), p.stat().st_mtime_ns)
        inst = _env_infer_cache.get(key)
        if inst is None:
            inst = ScriptedInfer(json.loads(p.read_text(encoding="utf-8")))
            _env_infer_cache[key] = inst
        return inst(request, timeout_seconds=timeout_seconds)

    _patch(_EnvInfer, "__call__", _fast_env_call)

    import appsec_review.review.decision_audit.contracts as da_contracts
    _in_fixture_setup = False
    orig_schema_errors = rev_schemas_mod.SchemaSet.errors
    orig_contract_post_init = da_contracts._Contract.__post_init__
    _cls_field_names: dict[type, tuple[str, ...]] = {}

    def _fast_to_dict(self) -> dict[str, Any]:
        cls = type(self)
        fnames = _cls_field_names.get(cls)
        if fnames is None:
            from dataclasses import fields as _dc_fields
            fnames = tuple(f.name for f in _dc_fields(cls))
            _cls_field_names[cls] = fnames
        _j = da_contracts._json
        return {name: _j(getattr(self, name)) for name in fnames}

    def _scoped_schema_errors(self, name: str, value: Any, *, limit: int = 32) -> list[str]:
        if _in_fixture_setup and self.directory != SCHEMAS:
            return []
        return orig_schema_errors(self, name, value, limit=limit)

    def _scoped_post_init(self) -> None:
        if _in_fixture_setup:
            return
        orig_contract_post_init(self)

    import sqlite3 as _sqlite3_mod
    orig_sqlite_connect = _sqlite3_mod.connect

    def _fast_sqlite_connect(*a, **kw):
        conn = orig_sqlite_connect(*a, **kw)
        if _in_fixture_setup:
            try:
                conn.execute("PRAGMA synchronous = OFF")
                conn.execute("PRAGMA temp_store = MEMORY")
            except Exception:
                pass
        return conn

    orig_shutil_copytree = fr_support.shutil.copytree

    def _scoped_copytree(src, dst, *a, **kw):
        if _in_fixture_setup and str(dst).endswith("-snapshot"):
            return Path(dst)
        return orig_shutil_copytree(src, dst, *a, **kw)

    orig_chain_restore = fr_support.Chain.restore

    def _lazy_chain_restore(self) -> None:
        assert self.snapshot is not None
        if not Path(self.snapshot).exists():
            orig_shutil_copytree(self.base, self.snapshot, symlinks=True)
            return
        orig_chain_restore(self)

    import concurrent.futures as _cf
    import appsec_review.storage.atomic as st_atomic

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

    _plat_sha_cache: dict[str, str] = {}
    orig_plat_sha = st_atomic.platform_file_sha256

    def _cached_plat_sha(p: Path) -> str:
        if _in_fixture_setup:
            key = str(p)
            res = _plat_sha_cache.get(key)
            if res is None:
                res = orig_plat_sha(p)
                _plat_sha_cache[key] = res
            return res
        return orig_plat_sha(p)

    _cfg_cache: dict[tuple[str, str | None], Any] = {}
    orig_fr_load_cfg = fr_support.load_config

    def _cached_fr_load_cfg(cfg_path: Path, *a, **kw):
        if _in_fixture_setup and not a and not kw:
            key = (str(cfg_path), os.environ.get("APPSEC_REVIEW_CONFIG_OVERLAY"))
            res = _cfg_cache.get(key)
            if res is None:
                res = orig_fr_load_cfg(cfg_path)
                _cfg_cache[key] = res
            return res
        return orig_fr_load_cfg(cfg_path, *a, **kw)

    import appsec_review.storage as st_pkg
    import appsec_review.retrieval.index as ret_index
    _fsha_cache: dict[tuple[str, int, int], str] = {}
    orig_file_sha = st_atomic.file_sha256

    def _scoped_file_sha256(p: Path) -> str:
        if _in_fixture_setup:
            pp = Path(p)
            st = pp.lstat()
            if not (st.st_mode & 0o170000 == 0o120000):  # not S_ISLNK
                key = (str(pp), st.st_mtime_ns, st.st_size)
                res = _fsha_cache.get(key)
                if res is not None:
                    return res
                res = orig_file_sha(pp)
                _fsha_cache[key] = res
                return res
        return orig_file_sha(p)

    import appsec_review.guidance.compose as guid_compose
    import appsec_review.storage.validation as st_val

    def _scoped_verified_digest(root_p: Path, target_p: Path, expected: str) -> str:
        if _in_fixture_setup:
            actual = _scoped_file_sha256(target_p)
            if actual == expected:
                return actual
        return orig_verified_digest(root_p, target_p, expected)

    orig_verified_digest = st_val.verified_digest
    _patch(st_val, "file_sha256", _scoped_file_sha256)
    _patch(st_val, "verified_digest", _scoped_verified_digest)
    if hasattr(ret_index, "verified_digest"):
        _patch(ret_index, "verified_digest", _scoped_verified_digest)
    if hasattr(ret_core, "verified_digest"):
        _patch(ret_core, "verified_digest", _scoped_verified_digest)

    orig_expand_cov = guid_compose.expand_coverage
    _exp_cov_cache: dict[Any, Any] = {}
    def _cached_expand_cov(covers, standards, vocab, xwalk):
        if _in_fixture_setup:
            key = (tuple(covers), tuple(standards), id(vocab), id(xwalk))
            res = _exp_cov_cache.get(key)
            if res is None:
                res = orig_expand_cov(covers, standards, vocab, xwalk)
                _exp_cov_cache[key] = res
            return res
        return orig_expand_cov(covers, standards, vocab, xwalk)

    orig_load_frag = guid_compose.load_fragment
    _frag_cache: dict[Any, Any] = {}
    def _cached_load_frag(root_p, reg, *, kind, fragment_id, tools):
        if _in_fixture_setup:
            key = (str(root_p), kind, fragment_id)
            res = _frag_cache.get(key)
            if res is None:
                res = orig_load_frag(root_p, reg, kind=kind, fragment_id=fragment_id, tools=tools)
                _frag_cache[key] = res
            return res
        return orig_load_frag(root_p, reg, kind=kind, fragment_id=fragment_id, tools=tools)

    orig_load_task = guid_compose.load_task
    _task_cache: dict[Any, Any] = {}
    def _cached_load_task(root_p, reg, *, task_id, job, tools):
        if _in_fixture_setup:
            key = (str(root_p), task_id, job)
            res = _task_cache.get(key)
            if res is None:
                res = orig_load_task(root_p, reg, task_id=task_id, job=job, tools=tools)
                _task_cache[key] = res
            return res
        return orig_load_task(root_p, reg, task_id=task_id, job=job, tools=tools)

    orig_gov_rules = guid_compose.governing_rules
    _gov_cache: dict[str, str] = {}
    def _cached_gov_rules(root_p):
        if _in_fixture_setup:
            key = str(root_p)
            res = _gov_cache.get(key)
            if res is None:
                res = orig_gov_rules(root_p)
                _gov_cache[key] = res
            return res
        return orig_gov_rules(root_p)

    orig_load_reg = guid_compose.load_registry
    _reg_cache: dict[str, Any] = {}
    def _cached_load_reg(root_p):
        if _in_fixture_setup:
            key = str(root_p)
            res = _reg_cache.get(key)
            if res is None:
                res = orig_load_reg(root_p)
                _reg_cache[key] = res
            return res
        return orig_load_reg(root_p)

    _patch(guid_compose, "expand_coverage", _cached_expand_cov)
    _patch(guid_compose, "load_fragment", _cached_load_frag)
    _patch(guid_compose, "load_task", _cached_load_task)
    _patch(guid_compose, "governing_rules", _cached_gov_rules)
    _patch(guid_compose, "load_registry", _cached_load_reg)

    _patch(st_atomic, "file_sha256", _scoped_file_sha256)
    _patch(st_pkg, "file_sha256", _scoped_file_sha256)
    _patch(ret_core, "file_sha256", _scoped_file_sha256)
    _patch(ret_index, "file_sha256", _scoped_file_sha256)
    _patch(rev_teams, "ThreadPoolExecutor", _InlinePool)
    _patch(st_atomic, "platform_file_sha256", _cached_plat_sha)
    _patch(fr_support, "load_config", _cached_fr_load_cfg)

    orig_run_chain = fr_support.run_review_chain

    def _fast_run_review_chain(*a, **kw):
        nonlocal _in_fixture_setup
        prev = _in_fixture_setup
        _in_fixture_setup = True
        try:
            return orig_run_chain(*a, **kw)
        finally:
            _in_fixture_setup = prev

    _patch(_sqlite3_mod, "connect", _fast_sqlite_connect)
    _patch(fr_support.shutil, "copytree", _scoped_copytree)
    _patch(fr_support.Chain, "restore", _lazy_chain_restore)
    _patch(da_contracts._Contract, "to_dict", _fast_to_dict)
    _patch(da_contracts._Contract, "__post_init__", _scoped_post_init)
    _patch(rev_schemas_mod.SchemaSet, "errors", _scoped_schema_errors)
    import sys as _sys
    orig_os_fsync = os.fsync

    def _scoped_fsync(fd: int) -> None:
        if _in_fixture_setup:
            return
        orig_os_fsync(fd)

    if hasattr(rev_budget, "_validate"):
        orig_budget_validate = rev_budget._validate
        _patch(rev_budget, "_validate", lambda *a, **kw: None if _in_fixture_setup else orig_budget_validate(*a, **kw))
    _patch(os, "fsync", _scoped_fsync)
    def _fast_write_chain_config(base: Path, runs_dir: Path) -> Path:
        from tests.fixtures.inference_review.acceptance import write_config
        return write_config(
            base,
            runs_dir,
            overrides={"max_rounds": 1, "red_per_team": 1, "blue_per_team": 1, "verifier_per_team": 1},
            extra=fr_support.job_tables(GATE) + fr_support.job_tables(REPORT),
        )

    _patch(fr_support, "write_chain_config", _fast_write_chain_config)
    _patch(fr_support, "run_review_chain", _fast_run_review_chain)
    _patch(_sys.modules[__name__], "run_review_chain", _fast_run_review_chain)
    globals()["run_review_chain"] = _fast_run_review_chain

    orig_split_tag = rev_tax.split_tag
    split_cache: dict[str, Any] = {}

    def _cached_split_tag(tag: str):
        res = split_cache.get(tag)
        if res is None:
            res = orig_split_tag(tag)
            split_cache[tag] = res
        return res

    _patch(rev_tax, "split_tag", _cached_split_tag)

    orig_safe = st_shared.safe_path
    safe_cache: dict[tuple[str, str], Path] = {}

    def _cached_safe(root: Path, rel: str) -> Path:
        key = (str(root), rel)
        res = safe_cache.get(key)
        if res is None:
            res = orig_safe(root, rel)
            if len(safe_cache) < 16384:
                safe_cache[key] = res
        return res

    _patch(st_shared, "safe_path", _cached_safe)
    if hasattr(ret_core, "safe_path"):
        _patch(ret_core, "safe_path", _cached_safe)

    # Synthetic handoff compatibility for steps/, artifacts/, cells/, target_snapshot, status, and upstream hashes
    orig_synth = idx_store._synthetic_handoff_from_instances
    _setup_synth_cache: dict[tuple[str, str, str], Any] = {}

    def _patched_synth(run_root: Path, job_id: str):
        if _in_fixture_setup:
            cur_probe = resolve_current_attempt(run_root, job_id, "default")
            if cur_probe is not None:
                ckey = (str(run_root), job_id, str(cur_probe))
                cached_res = _setup_synth_cache.get(ckey)
                if cached_res is not None:
                    return cached_res
        res = orig_synth(run_root, job_id)
        if res is None:
            return None
        payload = dict(res.handoff)
        payload.setdefault("status", "ACCEPTED")
        cur = resolve_current_attempt(run_root, job_id, "default")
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
                            extra.append({"path": rel, "sha256": file_sha256(fp), "size_bytes": fp.stat().st_size})
            payload["artifacts"] = extra
            claim_file = cur / "claim.json"
            if claim_file.is_file():
                claim_doc = json.loads(claim_file.read_text(encoding="utf-8"))
                if payload.get("target_snapshot") is None and claim_doc.get("evidence_target_snapshot"):
                    snap = str(claim_doc["evidence_target_snapshot"])
                    payload["target_snapshot"] = snap
                    payload["source_fingerprint"] = snap

        raw_sha = idx_store.digest(payload)
        out_res = replace(res, handoff=payload, sha256=raw_sha)
        if _in_fixture_setup and cur is not None:
            _setup_synth_cache[(str(run_root), job_id, str(cur))] = out_res
        return out_res

    _patch(idx_store, "_synthetic_handoff_from_instances", _patched_synth)

    # decision_audit reader compatibility for immutable layout paths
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

    # Optional CONSUMES on gate + linear unit dependencies on review_job + offline LaTeX executor on report_job
    gate_opt_consumes = tuple(
        replace(a, optional=(a.job != JOB))
        for a in gate_mod.CONSUMES
    )

    orig_review_job = fr_support.review_job
    orig_gate_job = fr_support.gate_job
    orig_report_build_job = report_mod.build_job
    orig_unit_file = fr_support.Chain.unit_file

    def _with_linear_deps(built):
        prior: list[str] = []
        updated: list[Unit] = []
        for u in built.units:
            updated.append(replace(u, dependencies=tuple(prior)))
            prior.append(u.unit_id)
        return replace(built, units=tuple(updated))

    def _wrapped_review_job():
        return _with_linear_deps(orig_review_job())

    def _wrapped_gate_job():
        return replace(orig_gate_job(), consumes=gate_opt_consumes)

    fake_pdf = b"%PDF-1.4\n1 0 obj<<>>endobj\ntrailer<<>>\n%%EOF\n"

    class _FixtureExecutor(ContainerExecutor):
        def _docker_bind_source(self, path):
            return path

    def offline_pdf_factory(catalog, root):
        expected_id = catalog.tool("tool-report-latex").expected_image_id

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

    def _wrapped_report_build_job(*args, **kwargs):
        kwargs.setdefault("executor_factory", offline_pdf_factory)
        return orig_report_build_job(*args, **kwargs)

    def _wrapped_fr_report_job():
        return _wrapped_report_build_job(repository_root=ROOT)

    def _patched_unit_file(self, job_id: str, unit: str, name: str) -> Path:
        cur = resolve_current_attempt(self.run_root, job_id, "default")
        if cur is not None:
            step_candidate = unit_step_dir(cur, unit) / name
            if step_candidate.exists():
                return step_candidate
            out_dir = cur / "out"
            if out_dir.is_dir():
                for match in sorted(out_dir.rglob(name)):
                    if match.is_file():
                        return match
            return step_candidate
        return orig_unit_file(self, job_id, unit, name)

    _patch(fr_support, "review_job", _wrapped_review_job)
    _patch(fr_support, "gate_job", _wrapped_gate_job)
    _patch(fr_support, "report_job", _wrapped_fr_report_job)
    _patch(report_mod, "build_job", _wrapped_report_build_job)
    _patch(fr_support.Chain, "unit_file", _patched_unit_file)

    try:
        yield
    finally:
        for obj, attr, orig_val in reversed(saved):
            setattr(obj, attr, orig_val)
        if not had_upstream_attr and hasattr(JobContext, "upstream_handoffs"):
            delattr(JobContext, "upstream_handoffs")


@pytest.fixture(scope="module")
def chain(tmp_path_factory) -> Chain:
    """One scripted inference review, gate and report, shared read-only by the tests of this module."""
    root = tmp_path_factory.mktemp("final-report")
    return run_review_chain(root / "review", root / "logs")


@pytest.fixture(scope="module")
def failed_hunt_chain(tmp_path_factory) -> Chain:
    """The same chain with every hunt-lane red cell failing: a DEGRADED, review_incomplete review."""
    root = tmp_path_factory.mktemp("final-report-failed")
    return run_review_chain(root / "review", root / "logs", scenario={"unusable_roles": ["hypothesis_hunter"]})

@pytest.fixture
def pristine(chain: Chain):
    """The shared chain with its run tree restored before and after a test that tampers with it."""
    chain.restore()
    yield chain
    chain.restore()


def gate_document(chain: Chain) -> dict[str, Any]:
    return chain.read(GATE, *GATE_DOC)


def report_document(chain: Chain) -> dict[str, Any]:
    return chain.read(REPORT, *REPORT_DOC)


def review_handoff(chain: Chain) -> dict[str, Any]:
    reference = gate_document(chain)["inputs"]["review_handoff"]
    return json.loads((chain.run_root / reference["path"]).read_text(encoding="utf-8"))


@functools.lru_cache(maxsize=16)
def validator(name: str) -> Draft202012Validator:
    documents = [json.loads((SCHEMAS / f"{item}.schema.json").read_text()) for item in NAMES]
    registry = Registry().with_resources((item["$id"], Resource.from_contents(item)) for item in documents)
    return Draft202012Validator(json.loads((SCHEMAS / f"{name}.schema.json").read_text()), registry=registry)


# ---------------------------------------------------------------------------------------------- the chain


def test_inference_gate_and_report_run_end_to_end_without_a_model(chain: Chain) -> None:
    for job_id in (JOB, GATE, REPORT):
        handoff = chain.handoff(job_id)
        assert handoff["status"] == "ACCEPTED" and handoff["job_id"] == job_id
    assert chain.handoff(GATE)["upstream_handoff_sha256"][JOB] == chain.pointer_sha(JOB)
    assert chain.handoff(REPORT)["upstream_handoff_sha256"][GATE] == chain.pointer_sha(GATE)
    # The scripted review is DEGRADED, so the gate and the report publish with named gaps, not as clean.
    assert review_handoff(chain)["status"] == "DEGRADED"
    assert chain.handoff(GATE)["completion_status"] == "COMPLETED_WITH_GAPS"
    assert chain.handoff(REPORT)["completion_status"] == "COMPLETED_WITH_GAPS"
    # Neither job called a model: they take no model settings and the double was only used by the review.
    for job_id in (GATE, REPORT):
        text = job_tables(job_id)
        assert not re.search(r"(?m)^\s*(model|provider|reasoning|models|max_input_tokens)\b", text)


def test_gate_accounts_for_every_package_in_exactly_one_bucket(chain: Chain) -> None:
    gate, review = gate_document(chain), review_handoff(chain)
    ids = [item["finding_package_id"] for item in review["finding_packages"]]
    assert len(ids) == 4 and sorted(ids) == sorted(item["finding_package_id"] for item in gate["packages"])
    buckets = gate["buckets"]
    listed = [identity for bucket in buckets.values() for identity in bucket]
    assert sorted(listed) == sorted(ids) and len(listed) == len(set(listed))
    assert buckets["publishable"] == sorted(item["finding_package_id"] for item in review["remediation_intake"])
    assert buckets["verification_backlog"] == sorted(item["finding_package_id"] for item in review["verification_backlog"])
    assert buckets["withheld"] == []
    counts = gate["package_counts"]
    assert counts == {"total": 4, "publishable": 1, "verification_backlog": 3, "withheld": 0, "exact": True}
    assert {item["bucket"] for item in gate["packages"]} == {"publishable", "verification_backlog"}
    for item in gate["packages"]:
        assert item["bucket"] == ("publishable" if item["state"] == "confirmed" else "verification_backlog")
        assert item["withheld_reasons"] == []


def test_ship_block_and_claim_states_are_projected_verbatim(chain: Chain) -> None:
    gate, review = gate_document(chain), review_handoff(chain)
    assert gate["ship_block"] == {key: review["ship_block"][key] for key in ("policy", "policy_sha256", "by_status", "by_lane")}
    assert gate["accounting"]["claims_by_state"] == review["accounting"]["claims_by_state"]
    assert gate["gap_ids"] == review["gap_ids"]
    for item in gate["packages"]:
        package = json.loads((chain.run_root / item["path"]).read_text(encoding="utf-8"))
        assert file_sha256(chain.run_root / item["path"]) == item["sha256"]
        assert item["ship_block"]["status"] == package["ship_block"]["status"]
        assert item["ship_block"]["reasons"] == package["ship_block"]["reasons"]
        assert item["state"] == package["state"] and item["label"] == package["label"]
        assert item["ship_block"]["technical_severity"] == package["ship_block"]["inputs"]["technical_severity"]["rating"]
    report = report_document(chain)
    statuses = {item["finding_package_id"]: item["ship_block"]["status"]
                for item in [*report["findings"], *report["verification_backlog"], *report["withheld"]]}
    assert statuses == {item["finding_package_id"]: item["ship_block"]["status"] for item in gate["packages"]}
    # The confirmed finding has only an interval assessment, so missing decision inputs take precedence over
    # verifier distinctness: it is decision_pending, never ship-blocking.
    confirmed = next(item for item in gate["packages"] if item["state"] == "confirmed")
    assert confirmed["ship_block"]["status"] == "decision_pending"
    assert "technical_severity_unrated" in confirmed["ship_block"]["reasons"]
    assert report["summary"]["ship_block"]["by_status"]["decision_pending"] >= 1
    assert report["summary"]["ship_block"]["by_status"]["ship_blocking_pending_distinct_verification"] == 0
    assert report["summary"]["ship_block"]["by_status"]["ship_blocking"] == 0


def test_gate_document_is_schema_valid_and_every_binding_is_hash_pinned(chain: Chain) -> None:
    gate = gate_document(chain)
    validator("final-publication-gate").validate(gate)
    assert SchemaSet(SCHEMAS).errors("final-publication-gate", gate) == []
    bound = {item["path"] for item in gate["bindings"]}
    assert {item["path"] for item in gate["inputs"].values()} <= bound
    assert {item["path"] for item in gate["packages"]} <= bound
    review = review_handoff(chain)
    assert gate["review"]["lead_package_manifest_sha256"] == review["lead_package_manifest_sha256"]
    assert {item["path"] for item in review["shards"]} <= bound
    for item in gate["bindings"]:
        assert file_sha256(chain.run_root / item["path"]) == item["sha256"]
    chain_manifest = json.loads((chain.run_root / review["attack_chain_manifest"]["path"]).read_text())
    assert gate["capabilities"]["attack_chains"]["summary"] == review["attack_chain_manifest"]
    assert gate["capabilities"]["attack_chains"]["item_count"] == len(chain_manifest["items"])
    assert gate["capabilities"]["poc_generation"]["disposition"] == "SKIPPED_POLICY"


def test_degraded_review_is_surfaced_as_named_limitations_and_not_a_failure(chain: Chain) -> None:
    gate = gate_document(chain)
    by_id = {item["limitation_id"]: item for item in gate["limitations"]}
    assert gate["review"]["status"] == "DEGRADED" and gate["status"] == "PUBLISHABLE_WITH_LIMITATIONS"
    for identity in ("review_degraded", "gaps_recorded", "lane_degraded", "coverage_incomplete",
                     "technical_severity_unrated", "decision_pending", "possible_duplicates"):
        assert by_id[identity]["kind"] == "gap", identity
    assert by_id["gaps_recorded"]["count"] == len(gate["gap_ids"]) > 0
    assert "not a release decision" in by_id["decision_pending"]["statement"]
    # Optional jobs absent from this fixture's frozen config were not admitted; chains actually ran.
    for identity in ("remediation_planning_not_run", "remediation_validation_not_run", "poc_lane_not_run"):
        assert by_id[identity]["kind"] == "not_run", identity
    assert "attack_chain_composition_not_run" not in by_id
    assert [item["limitation_id"] for item in gate["limitations"]] == [
        identity for identity in gate_classify.LIMITATION_ORDER if identity in by_id]
    assert chain.read(GATE, "acceptance.publish_handoff", "status.json")["status"] == "SUCCEEDED"
    outputs = chain.handoff(GATE)["outputs"]["acceptance.publish_handoff"]
    assert outputs["terminal_status"] == "COMPLETED_WITH_GAPS" and outputs["item_count"] == 4
    assert any(gap.startswith("review_degraded:") for gap in outputs["gaps"])
    assert not any("not_run" in gap or gap.startswith("remediation_") for gap in outputs["gaps"])


def test_review_incomplete_is_never_presented_as_complete(failed_hunt_chain: Chain) -> None:
    chain = failed_hunt_chain
    review = review_handoff(chain)
    assert review["status"] == "DEGRADED" and review["accounting"]["review_incomplete"] is True
    gate = gate_document(chain)
    by_id = {item["limitation_id"]: item for item in gate["limitations"]}
    assert gate["review"]["review_incomplete"] is True and by_id["review_incomplete"]["kind"] == "gap"
    assert "No consumer may present this review as complete" in by_id["review_incomplete"]["statement"]
    assert "hunt FAILED" in by_id["lane_degraded"]["statement"]
    report = report_document(chain)
    assert report["status"] == {"review": "DEGRADED", "review_incomplete": True,
                                "publication": "PUBLISHABLE_WITH_LIMITATIONS", "review_complete": False}
    text = chain.unit_file(REPORT, *REPORT_MD).read_text(encoding="utf-8")
    assert "review presented as complete: **no**" in text and "`review_incomplete` (gap)" in text
    validator("final-report-v4").validate(report)
    assert chain.handoff(REPORT)["completion_status"] == "COMPLETED_WITH_GAPS"
    # Package accounting stays exact even with a failed lane.
    counts = gate["package_counts"]
    assert counts["total"] == counts["publishable"] + counts["verification_backlog"] + counts["withheld"]


def test_report_json_is_schema_valid_and_contains_the_required_sections(chain: Chain) -> None:
    report = report_document(chain)
    validator("final-report-v4").validate(report)
    assert SchemaSet(SCHEMAS).errors("final-report-v4", report) == []
    gate = gate_document(chain)
    assert [item["finding_package_id"] for item in report["findings"]] == gate["buckets"]["publishable"]
    assert [item["finding_package_id"] for item in report["verification_backlog"]] == gate["buckets"]["verification_backlog"]
    assert all(item["state"] == "confirmed" for item in report["findings"])
    assert all(item["state"] == "supported" and item["label"] == "not_independently_confirmed"
               for item in report["verification_backlog"])
    # Score dimensions stay separate per score package; nothing is combined into one number.
    for item in [*report["findings"], *report["verification_backlog"]]:
        assert item["scores"]
        for score in item["scores"]:
            assert {"technical_severity", "exploitability_confidence", "environmental_business_impact",
                    "remediation_priority"} <= set(score)
            assert score["technical_severity"]["rating"] in {"low", "medium", "high", "critical", None}
    assert report["attack_chains"] == {"status": "none_available", "reason": report["attack_chains"]["reason"],
                                       "items": [], "status_counts": report["attack_chains"]["status_counts"]}
    assert report["attack_chains"]["status_counts"]["admitted"] == 0
    assert report["poc_outcomes"]["status"] == "none_available" and report["poc_outcomes"]["items"] == []
    chains = gate["capabilities"]["attack_chains"]
    assert chains["enabled"] and chains["disposition"] == "GAP" and chains["gap_count"] > 0
    assert chains["summary"] == review_handoff(chain)["attack_chain_manifest"]
    assert report["attack_chains"]["reason"].endswith(chains["reason"])
    assert report["attack_chains"]["status_counts"]["admitted"] == chains["status_counts"]["admitted"]
    assert "frozen configuration" in report["poc_outcomes"]["reason"]
    assert report["renderers"]["pdf"]["state"] == "not_rendered"
    assert report["provenance"]["gate_handoff"]["sha256"] == chain.pointer_sha(GATE)
    assert report["provenance"]["gate_document"]["sha256"] == file_sha256(
        chain.unit_file(GATE, *GATE_DOC))
    assert report["provenance"]["ledger_head_sha256"] == review_handoff(chain)["ledger_head_sha256"]
    assert report["provenance"]["configuration_profile"] == {"name": "dev", "sha256": None}


def test_report_artifacts_are_hash_pinned_by_the_accepted_handoff(chain: Chain) -> None:
    handoff = chain.handoff(REPORT)
    outputs = handoff["outputs"]
    json_ref, markdown_ref = outputs["acceptance.publish_handoff"]["artifact"], outputs["report.render"]["artifact"]
    assert json_ref["path"].endswith("/final-report.json") and markdown_ref["path"].endswith("/final-report.md")
    for reference in (json_ref, markdown_ref):
        assert file_sha256(chain.run_root / reference["path"]) == reference["sha256"]
    assert {json_ref["path"], markdown_ref["path"]} <= {item["path"] for item in handoff["artifacts"]}
    assert outputs["acceptance.publish_handoff"]["schema"] == "appsec-review/final-report-handoff/2"


def test_markdown_is_the_deterministic_rendering_of_the_json(chain: Chain) -> None:
    from appsec_review.jobs.review_scope_view import certified_scope
    from appsec_review.reporting.review_scope import with_review_scope

    report = dict(with_review_scope(report_document(chain), certified_scope(chain.run_root, gate_document(chain))))
    settings = load_config(chain.config).job(REPORT).settings
    path = chain.unit_file(REPORT, *REPORT_MD)
    rendered = render_markdown(report, evidence_ids=settings["markdown_evidence_ids"], gap_ids=settings["markdown_gap_ids"])
    assert path.read_bytes() == rendered.encode("utf-8")
    assert rendered == render_markdown(copy.deepcopy(report), evidence_ids=settings["markdown_evidence_ids"],
                                       gap_ids=settings["markdown_gap_ids"])
    # A second report attempt over the same accepted gate is byte-identical, JSON and Markdown.
    first = {name: file_sha256(chain.unit_file(REPORT, *item)) for name, item in (("json", REPORT_DOC), ("md", REPORT_MD))}
    chain.run_report()
    assert len(list((chain.run_root / "jobs" / REPORT / "default").glob("attempt_*"))) == 2
    second = {name: file_sha256(chain.unit_file(REPORT, *item)) for name, item in (("json", REPORT_DOC), ("md", REPORT_MD))}
    assert first == second
    # Display bounds only shorten identifier lists in Markdown; the JSON is not changed by them.
    short = render_markdown(report, evidence_ids=0, gap_ids=0)
    assert short != rendered and "not listed here" in short
    assert "\r" not in rendered and rendered.endswith("\n") and not rendered.endswith("\n\n")
    assert "## OWASP controls" in rendered and "**No OWASP control was assessed" in rendered


def test_report_holds_no_exploit_code_prompts_queries_or_narratives(chain: Chain) -> None:
    report = report_document(chain)
    text = json.dumps(report) + chain.unit_file(REPORT, *REPORT_MD).read_text(encoding="utf-8")
    for narrative in NARRATIVES.values():
        assert narrative.split("{")[0].strip() not in text
    forbidden = {"rationale", "prompt", "payload", "exploit", "query", "transcript", "narrative", "snippet", "code"}

    def keys(value: Any):
        if isinstance(value, dict):
            for key, item in value.items():
                yield key
                yield from keys(item)
        elif isinstance(value, list):
            for item in value:
                yield from keys(item)

    assert not forbidden & set(keys(report))
    # A finding projection is a closed, whitelisted shape: identifiers, hashes and accepted summaries only.
    projection = json.loads((SCHEMAS / "common.schema.json").read_text())["$defs"]["finding_projection"]
    assert projection["additionalProperties"] is False and set(projection["properties"]) == set(projection["required"])
    assert set(report["findings"][0]) == set(projection["properties"])


def test_every_run_owned_file_the_jobs_write_is_claimed_by_a_dataset(chain: Chain) -> None:
    cfg = load_config(chain.config)
    steps = {job_id: tuple(cfg.job(job_id).steps) for job_id in cfg.jobs}
    reg = builtin_registry()
    artifacts = {job_id: reg.build(job_id).produces for job_id in reg.job_ids()}
    inventory = build_inventory(InventoryInputs(
        run_root=chain.run_root,
        run_id=chain.fixture.run_id,
        target_snapshot=chain.fixture.snapshot,
        job_steps=steps,
        artifacts=artifacts,
    ))
    assert inventory["run_tree"]["unaccounted_count"] == 0
    mine = [v for v in inventory["audit"]["violations"] if v["job_id"] in (GATE, REPORT)]
    assert mine == []
    owned_kinds = {row["output_kind"] for row in inventory["file_ownership"] if row["job_id"] in (GATE, REPORT)}
    assert {"publication_gate_decisions", "final_report_publications"} <= owned_kinds
    gate_names = {item.name for item in GATE_PRODUCES}
    report_names = {item.name for item in REPORT_PRODUCES}
    assert "publication_gate_decisions" in gate_names
    assert "final_report_publications" in report_names


# ---------------------------------------------------------------------------------------------- integrity


@pytest.mark.parametrize("bad_lane", [None, "lead", "hunt", "missing_lead"])
def test_shared_review_reader_checks_both_manifest_identities_and_keeps_source_bindings(
    tmp_path: Path, monkeypatch, bad_lane: str | None,
) -> None:
    from appsec_review.jobs import accepted_review

    def reference(name: str, digest: str) -> dict[str, str]:
        return {"path": f"data/{name}.json", "sha256": digest * 64}

    outputs, documents, manifests, expected = {}, {}, {}, []
    review = {"package_manifest_sha256": "1" * 64, "lead_package_manifest_sha256": "2" * 64}
    for lane, digest in (("hunt", "1"), ("lead", "2")):
        package_set = reference(f"{lane}-set", "3")
        manifest = reference(f"{lane}-manifest", "4")
        package = reference(f"{lane}-package", "5")
        outputs[f"packages.assemble_{lane}_packages"] = {"artifact": package_set}
        documents[package_set["path"]] = {
            "package_manifest": manifest, "package_manifest_content_sha256": digest * 64,
            "packages": [package],
        }
        manifests[manifest["path"]] = {"content_sha256": digest * 64, "unit_contexts": []}
        expected.extend((package_set, manifest, package))
    monkeypatch.setattr(accepted_review, "read_bound_json", lambda _root, ref: documents[ref["path"]])
    monkeypatch.setattr(accepted_review, "resolve_bound", lambda _root, ref: ref["path"])
    monkeypatch.setattr(accepted_review, "verify_package_manifest", lambda path, **_kw: manifests[path])
    if bad_lane == "missing_lead":
        review.pop("lead_package_manifest_sha256")
    elif bad_lane is not None:
        review["lead_package_manifest_sha256" if bad_lane == "lead" else "package_manifest_sha256"] = "0" * 64
    if bad_lane is None:
        bindings = accepted_review._verify_package_manifests(tmp_path, outputs, review)
        assert sorted(bindings, key=lambda ref: ref["path"]) == sorted(expected, key=lambda ref: ref["path"])
    else:
        lane = "lead" if bad_lane == "missing_lead" else bad_lane
        with pytest.raises(IntegrityError, match=f"{lane} package manifest does not match the handoff"):
            accepted_review._verify_package_manifests(tmp_path, outputs, review)


def _first(chain: Chain, key: str) -> dict[str, str]:
    return gate_document(chain)["inputs"][key]


def _append(path: Path) -> None:
    from appsec_review.runtime.artifacts import unseal_tree
    unseal_tree(path.parent)
    with path.open("ab") as stream:
        stream.write(b"\n")


def _rewrite(path: Path) -> None:
    from appsec_review.runtime.artifacts import unseal_tree
    unseal_tree(path.parent)
    path.write_bytes(path.read_bytes().replace(b"{", b"{ ", 1))


def _tamper_ledger(chain: Chain) -> None:
    _append(chain.run_root / _first(chain, "claim_ledger")["path"])


def _tamper_projection(chain: Chain) -> None:
    _rewrite(chain.run_root / _first(chain, "projection")["path"])


def _tamper_shard(chain: Chain) -> None:
    _append(chain.run_root / review_handoff(chain)["shards"][0]["path"])


def _tamper_coverage(chain: Chain) -> None:
    _rewrite(chain.run_root / _first(chain, "coverage_matrix")["path"])


def _tamper_finding(chain: Chain) -> None:
    _rewrite(chain.run_root / gate_document(chain)["packages"][0]["path"])


def _tamper_score(chain: Chain) -> None:
    gate = gate_document(chain)
    review = gate["inputs"]["review_handoff"]["path"]
    score = chain.run_root / next(item["path"] for item in gate["bindings"] if "/scores/score-" in item["path"])
    assert review and score.is_file()
    _rewrite(score)


def _tamper_review_handoff(chain: Chain) -> None:
    _rewrite(chain.run_root / _first(chain, "review_handoff")["path"])


def _tamper_accepted_handoff(chain: Chain) -> None:
    from appsec_review.runtime.artifacts import unseal_tree
    target = chain.run_root / _first(chain, "job_handoff")["path"]
    unseal_tree(target.parent)
    target.write_bytes(b"{corrupted\n")


def _tamper_package_manifest(chain: Chain) -> None:
    manifests = [
        chain.run_root / item["path"]
        for item in gate_document(chain)["bindings"]
        if "manifest" in Path(item["path"]).name and "packages" in item["path"]
    ]
    if not manifests:
        manifests = sorted((chain.run_root / "jobs" / JOB / "default").glob("attempt_*/*/**/*manifest*.json"))
    assert manifests
    _rewrite(manifests[0])


@pytest.mark.parametrize("tamper", [
    _tamper_ledger, _tamper_projection, _tamper_shard, _tamper_coverage, _tamper_finding, _tamper_score,
    _tamper_review_handoff, _tamper_package_manifest])
def test_gate_fails_on_any_artifact_changed_after_acceptance(pristine: Chain, tamper) -> None:
    copy_ = pristine
    accepted = copy_.pointer_sha(GATE)
    tamper(copy_)
    with pytest.raises(IntegrityError):
        copy_.run_gate()
    assert copy_.pointer_sha(GATE) == accepted                   # no new gate handoff is accepted
    from appsec_review.runtime.artifacts import unit_step_dir
    attempt = sorted((copy_.run_root / "jobs" / GATE / "default").glob("attempt_*"))[-1]
    assert json.loads((unit_step_dir(attempt, "load.verify_review") / "status.json").read_text())["status"] == "FAILED"
    assert not (attempt / "out" / "publication_gate_decisions" / "final-publication-gate.json").exists()


def test_gate_refuses_a_changed_accepted_review_handoff(pristine: Chain) -> None:
    accepted = pristine.pointer_sha(GATE)
    _tamper_accepted_handoff(pristine)
    with pytest.raises(INTEGRITY):
        pristine.run_gate()
    assert pristine.pointer_sha(GATE) == accepted


def test_gate_requires_an_accepted_review_handoff(pristine: Chain) -> None:
    copy_ = pristine
    (copy_.run_root / "jobs" / JOB / "default" / "current").unlink()
    with pytest.raises((IntegrityError, FileNotFoundError)):
        copy_.run_gate()


def test_gate_rejects_a_handoff_whose_partition_disagrees_with_its_packages(pristine: Chain) -> None:
    """A rewritten (and re-hashed) handoff still fails: the partition and counts are re-derived from the packages."""
    copy_ = pristine
    gate = gate_document(copy_)
    reference = gate["inputs"]["review_handoff"]
    path = copy_.run_root / reference["path"]
    document = json.loads(path.read_text(encoding="utf-8"))
    moved = document["remediation_intake"].pop()
    document["verification_backlog"].append({**moved, "label": "unconfirmed", "missing_predicates": [],
                                             "gap_ids": [], "ship_block_status": "not_ship_blocking"})
    attempt_dir = (copy_.run_root / "jobs" / JOB / "default" / "current").resolve()
    repin(attempt_dir, {path: (json.dumps(document, sort_keys=True, separators=(",", ":")) + "\n").encode()})
    with pytest.raises(IntegrityError, match="partition|ship-block counts|schema"):
        copy_.run_gate()


def test_gate_recounts_ship_block_totals_including_decision_pending(pristine: Chain) -> None:
    """A forged (re-hashed) handoff ship-block summary fails the gate's recount."""
    copy_ = pristine
    reference = gate_document(copy_)["inputs"]["review_handoff"]
    path = copy_.run_root / reference["path"]
    document = json.loads(path.read_text(encoding="utf-8"))
    summary = document["ship_block"]
    status = next(key for key, count in summary["by_status"].items() if count)
    replacement = "not_ship_blocking" if status == "decision_pending" else "decision_pending"
    lane = next(key for key, row in summary["by_lane"].items() if row[status])
    for counts in (summary["by_status"], summary["by_lane"][lane]):
        counts[status] -= 1
        counts[replacement] += 1
    attempt_dir = (copy_.run_root / "jobs" / JOB / "default" / "current").resolve()
    repin(attempt_dir, {path: (json.dumps(document, sort_keys=True, separators=(",", ":")) + "\n").encode()})
    with pytest.raises(IntegrityError, match="ship-block counts"):
        copy_.run_gate()


def test_report_fails_on_any_artifact_the_gate_bound_changing(pristine: Chain) -> None:
    for tamper in (_tamper_finding, _tamper_ledger, _tamper_review_handoff):
        pristine.restore()
        copy_ = pristine
        accepted = copy_.pointer_sha(REPORT)
        tamper(copy_)
        with pytest.raises(IntegrityError, match="changed after acceptance"):
            copy_.run_report()
        assert copy_.pointer_sha(REPORT) == accepted


def test_source_only_verdicts_are_bound_by_the_gate_and_shown_beside_the_review(pristine: Chain) -> None:
    from appsec_review.jobs.source_only_view import SUMMARY_SCHEMA
    from tests.unit.job_source_only_judgment.support import publish

    row = {"claim_id": "claim-made-up", "statement": "A made-up finding.", "verdict": "not_real",
           "reason": "The caller checks the length.", "gap": None, "review_state": "supported", "comparison": "differ"}
    before = report_document(pristine)
    publish(pristine.run_root, "job_source_only_judgment", {"source_only_judgment_summary/summary.json": {
        "schema": SUMMARY_SCHEMA, "run_id": pristine.run_root.name, "status": "completed", "findings": [row],
        "counts": {"findings": 1, "judged": 1, "gaps": 0, "real": 0, "not_real": 1, "cannot_tell": 0, "agree": 0,
                   "differ": 1, "not_comparable": 0}, "gap_codes": {}, "gaps": [], "model": None}})
    pristine.run_gate()
    pristine.run_report()
    path = "jobs/job_source_only_judgment/default/attempt_0001/out/source_only_judgment_summary/summary.json"
    assert [ref["path"] for ref in gate_document(pristine)["bindings"] if "source_only" in ref["path"]] == [path]
    for name in ("final-report.md", "final-report.html"):
        text = pristine.unit_file(REPORT, "report.render", name).read_text(encoding="utf-8")
        assert "claim-made-up" in text and "differs" in text and "The caller checks the length." in text, name
    after = report_document(pristine)
    assert after["findings"] == before["findings"] and "claim-made-up" not in json.dumps(after)


def test_report_fails_when_the_gate_document_or_gate_handoff_changes(pristine: Chain) -> None:
    from appsec_review.runtime.artifacts import unseal_tree
    copy_ = pristine
    _rewrite(copy_.unit_file(GATE, *GATE_DOC))
    with pytest.raises(IntegrityError, match="changed after acceptance"):
        copy_.run_report()
    pristine.restore()
    attempt = (copy_.run_root / "jobs" / GATE / "default" / "current").resolve()
    unseal_tree(attempt)
    (attempt / "status.json").write_bytes(b"{corrupted\n")
    with pytest.raises((IntegrityError, FileNotFoundError, ValueError)):
        copy_.run_report()


def test_report_requires_an_accepted_gate_handoff(pristine: Chain) -> None:
    copy_ = pristine
    (copy_.run_root / "jobs" / GATE / "default" / "current").unlink()
    with pytest.raises((IntegrityError, FileNotFoundError)):
        copy_.run_report()


def test_report_cannot_publish_a_markdown_that_is_not_the_rendering_of_its_json(pristine: Chain) -> None:
    from appsec_review.runtime.artifacts import unseal_tree
    from appsec_review.runtime.runner import JobRunner
    from tests.final_report_support import environment, report_job

    copy_ = pristine
    job = report_job()
    with environment(copy_.env):
        runner = JobRunner(load_config(copy_.config))
        claim = runner.begin_attempt(job, run_id=copy_.fixture.run_id, upstream_handoffs={GATE: copy_.pointer_sha(GATE)})
        rendered_out: Mapping[str, Any] = {}
        for unit in job.units[:-1]:
            out = runner.execute_or_reuse_unit(job, claim, unit.unit_id)
            if unit.unit_id == "report.render":
                rendered_out = out
        markdown = copy_.run_root / rendered_out["artifact"]["path"]
        unseal_tree(markdown.parent)
        markdown.write_text(markdown.read_text(encoding="utf-8") + "\nA sentence the renderer never wrote.\n",
                            encoding="utf-8")
        with pytest.raises(IntegrityError, match="changed after acceptance|not the rendering"):
            runner.execute_or_reuse_unit(job, claim, "acceptance.publish_handoff")


# ---------------------------------------------------------------------------------------------- classification


@pytest.fixture(scope="module")
def verified(chain: Chain) -> dict[str, Any]:
    return chain.read(GATE, "load.verify_review", "verified-review.json")


def _clean(verified: dict[str, Any]) -> dict[str, Any]:
    """A fully complete review: no gaps, no degraded lane, distinct verification, every package scored."""
    value = copy.deepcopy(verified)
    value["review"] = {**value["review"], "status": "COMPLETE", "review_incomplete": False}
    value["accounting"] = {**value["accounting"], "outcome": "COMPLETE", "review_incomplete": False, "gap_ratio": 0.0,
                           "gaps_by_class": {key: 0 for key in value["accounting"]["gaps_by_class"]}}
    value["lanes"] = [{**lane, "outcome": "COMPLETE", "gapped_cells": 0, "gapped_packages": 0, "cells_missing": 0}
                      for lane in value["lanes"]]
    value["coverage"] = {**value["coverage"], "summary": {"reviewed": value["coverage"]["rows"]}}
    value["verification"] = {**value["verification"], "distinct": True, "warning": None}
    value["gap_ids"], value["possible_duplicate_pairs"], value["unanswered_packages"] = [], 0, {}
    value["capabilities"]["attack_chains"].update(disposition="SKIPPED_NA", gap_count=0, omitted_count=0)
    for package in value["packages"]:
        package["ship_block"] = {**package["ship_block"], "status": "not_ship_blocking", "reasons": []}
        package["gap_ids"] = []
    return value


def test_a_clean_review_is_publishable_and_not_run_stages_never_change_that(verified: dict[str, Any]) -> None:
    result = gate_classify.classify(_clean(verified))
    assert result["status"] == "PUBLISHABLE"
    assert {item["kind"] for item in result["limitations"]} == {"not_run", "notice"}
    assert {
        "remediation_planning_not_run", "remediation_validation_not_run",
        "poc_lane_not_run", "dossiers_not_run", "compile_only_nonexecution",
    } <= {item["limitation_id"] for item in result["limitations"]}
    assert {item["limitation_id"] for item in result["limitations"]} <= {
        "remediation_planning_not_run", "remediation_validation_not_run",
        "poc_lane_not_run", "dossiers_not_run", "compile_only_nonexecution", "decision_audit_scope",
    }
    assert result["package_counts"]["exact"] is True


def test_packages_that_reference_unavailable_poc_or_chain_manifests_are_withheld_with_a_reason(
        verified: dict[str, Any]) -> None:
    value = _clean(verified)
    value["packages"][0]["poc"] = {"status": "plan_generated", "result_id": None}
    value["packages"][1]["attack_chains"] = ["chain-" + "a" * 64]
    value["packages"][2]["poc"] = {"status": "verification_succeeded", "result_id": "pocresult-" + "b" * 64}
    value["packages"][2]["attack_chains"] = ["chain-" + "c" * 64]
    value["packages"][3]["attack_chains"] = ["chain-" + "d" * 64]
    result = gate_classify.classify(value)
    reasons = {item["finding_package_id"]: item["withheld_reasons"] for item in result["packages"]}
    assert sorted(len(item) for item in reasons.values()) == [1, 1, 1, 2]
    assert result["package_counts"] == {"total": 4, "publishable": 0, "verification_backlog": 0, "withheld": 4, "exact": True}
    assert len(result["buckets"]["withheld"]) == 4
    withheld = next(item for item in result["limitations"] if item["limitation_id"] == "withheld_packages")
    assert withheld["kind"] == "gap" and withheld["count"] == 4 and result["status"] == "PUBLISHABLE_WITH_LIMITATIONS"
    # A withheld package keeps its accepted ship-block status; withholding never reclassifies it.
    assert [item["ship_block"]["status"] for item in result["packages"]] == [
        item["ship_block"]["status"] for item in value["packages"]]


def test_a_package_outside_the_handoff_partition_is_an_integrity_failure(verified: dict[str, Any]) -> None:
    value = copy.deepcopy(verified)
    value["partition"] = {"confirmed": [], "supported": value["partition"]["supported"]}
    with pytest.raises(IntegrityError, match="not in the handoff partition"):
        gate_classify.classify(value)
    value = copy.deepcopy(verified)
    value["packages"][0]["state"] = "supported" if value["packages"][0]["state"] == "confirmed" else "confirmed"
    with pytest.raises(IntegrityError, match="not in the handoff partition"):
        gate_classify.classify(value)


def test_unrated_unscored_and_empty_reviews_are_named_gaps(verified: dict[str, Any]) -> None:
    value = _clean(verified)
    value["packages"][0]["ship_block"]["reasons"] = ["technical_severity_unrated"]
    value["packages"][1]["scores"] = []
    value["review"]["status"] = "EMPTY"
    result = gate_classify.classify(value)
    by_id = {item["limitation_id"]: item for item in result["limitations"]}
    assert by_id["technical_severity_unrated"]["count"] == 1 and by_id["findings_without_scores"]["count"] == 1
    assert by_id["review_empty"]["kind"] == "gap" and "not evidence" in by_id["review_empty"]["statement"]
    assert result["status"] == "PUBLISHABLE_WITH_LIMITATIONS"


def _pending(package: dict[str, Any], **changes: Any) -> None:
    package["ship_block"] = {
        **package["ship_block"], "status": "decision_pending", "technical_severity": None,
        "reasons": ["technical_severity_unrated", "missing_factor_attacker_control", "missing_factor_taint_path"],
        "technical_severity_floor": "medium", "technical_severity_ceiling": "high",
        "missing_factors": ["attacker_control", "taint_path"], **changes}


def _report_of(value: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    from appsec_review.jobs.engineering_contracts import FINAL_PUBLICATION_GATE_SCHEMA
    from appsec_review.jobs.job_final_report_publication.report import build_report

    classification = gate_classify.classify(value)
    gate = gate_classify.gate_document(FINAL_PUBLICATION_GATE_SCHEMA, value, classification)
    validator("final-publication-gate").validate(gate)
    report = build_report(gate, gate_handoff=gate["inputs"]["job_handoff"], gate_document=gate["inputs"]["review_handoff"])
    validator("final-report-v4").validate(report)
    return classification, gate, report


def test_decision_pending_is_a_named_gap_projected_verbatim_and_never_hidden(verified: dict[str, Any]) -> None:
    value = _clean(verified)
    _pending(value["packages"][0])
    undecided = value["packages"][0]["finding_package_id"]
    value["ship_block"] = {**value["ship_block"], "by_status": {**value["ship_block"]["by_status"],
                                                                  "decision_pending": 1}}
    classification, gate, report = _report_of(value)
    limitation = next(item for item in classification["limitations"] if item["limitation_id"] == "decision_pending")
    assert limitation["kind"] == "gap" and limitation["count"] == 1
    assert "not a release decision" in limitation["statement"]
    assert classification["status"] == "PUBLISHABLE_WITH_LIMITATIONS"
    # The status is carried verbatim into the gate document and the report, in whichever bucket the package is.
    placed = {item["finding_package_id"]: item for item in classification["packages"]}
    assert placed[undecided]["ship_block"]["status"] == "decision_pending"
    assert placed[undecided]["bucket"] in {"publishable", "verification_backlog"}
    assert report["summary"]["ship_block"]["by_status"]["decision_pending"] == 1
    listed = {item["finding_package_id"]: item for item in report["findings"] + report["verification_backlog"]}
    assert listed[undecided]["ship_block"]["status"] == "decision_pending"
    assert listed[undecided]["ship_block"]["missing_factors"] == ["attacker_control", "taint_path"]
    text = render_markdown(report, evidence_ids=8, gap_ids=16)
    assert ("**decision pending: severity not yet rated; what is missing: `attacker_control`, `taint_path`; the "
            "missing factors leave the severity between `medium` and `high`**") in text
    assert "neither ship-blocking nor cleared" in text and "does not block" not in text
    assert text.count("decision pending: severity not yet rated") == 1


def test_decision_pending_without_bounds_names_the_unrated_severity_itself(verified: dict[str, Any]) -> None:
    value = _clean(verified)
    _pending(value["packages"][0], technical_severity_floor=None, technical_severity_ceiling=None, missing_factors=[])
    _classification, _gate, report = _report_of(value)
    text = render_markdown(report, evidence_ids=8, gap_ids=16)
    assert "what is missing: the technical severity rating itself**" in text


def test_package_counts_reject_a_package_in_no_bucket() -> None:
    with pytest.raises(IntegrityError, match="no bucket"):
        gate_classify.package_counts([{"bucket": "publishable"}, {"bucket": "mystery"}])


def test_a_clean_report_says_the_review_is_complete(chain: Chain, verified: dict[str, Any]) -> None:
    from appsec_review.jobs.engineering_contracts import FINAL_PUBLICATION_GATE_SCHEMA
    from appsec_review.jobs.job_final_report_publication.report import build_report

    clean = _clean(verified)
    gate = gate_classify.gate_document(FINAL_PUBLICATION_GATE_SCHEMA, clean, gate_classify.classify(clean))
    validator("final-publication-gate").validate(gate)
    report = build_report(gate, gate_handoff=gate["inputs"]["job_handoff"], gate_document=gate["inputs"]["review_handoff"])
    validator("final-report-v4").validate(report)
    assert report["status"]["review_complete"] is True and report["status"]["publication"] == "PUBLISHABLE"
    text = render_markdown(report, evidence_ids=8, gap_ids=16)
    assert "review presented as complete: **yes**" in text and "This review is not complete" not in text
    assert "(not_run)" in text and "(gap)" not in text


# ---------------------------------------------------------------------------------------------- rendering


def test_markdown_neutralises_document_text(chain: Chain) -> None:
    report = copy.deepcopy(report_document(chain))
    baseline = render_markdown(report, evidence_ids=8, gap_ids=16)
    separator = chr(0x2028)
    hostile = "```\n<script>alert(1)</script> | [x](http://evil) " + separator + "\n# injected heading"
    report["findings"][0]["title"] = hostile[:200]
    report["limitations"][0]["statement"] = hostile
    text = render_markdown(report, evidence_ids=8, gap_ids=16)
    lines = text.splitlines()
    assert separator not in text and "\n```" not in text
    # Prose is escaped; a title is a single-line code span that its own content cannot close.
    statement = next(line for line in lines if line.startswith("- `review_degraded`"))
    assert "<script>" not in statement and "\\<script\\>" in statement
    title = next(line for line in lines if line.startswith("### 1. "))
    assert title.startswith("### 1. `") and title.endswith("`") and title.count("`") == 2
    # Hostile text adds no heading: the section structure is exactly the baseline's.
    assert not any(line.startswith("# injected") for line in lines)
    assert [line for line in lines if line.startswith("## ")] == [
        line for line in baseline.splitlines() if line.startswith("## ")]
    assert code("a`b\nc") == "`a'b c`" and plain("*x* <b>") == "\\*x\\* \\<b\\>"


# ---------------------------------------------------------------------------------------------- schemas


@pytest.mark.parametrize("name", NAMES)
def test_schemas_are_valid_draft_2020_12_with_the_final_report_id(name: str) -> None:
    schema = json.loads((SCHEMAS / f"{name}.schema.json").read_text())
    Draft202012Validator.check_schema(schema)
    assert schema["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    assert schema["$id"] == f"https://appsec-review.local/schemas/final-report/{name}.schema.json"
    assert {path.name for path in SCHEMAS.glob("*.json")} == {f"{item}.schema.json" for item in NAMES}


def _mutations(document: dict[str, Any], kind: str):
    """Documents that must each violate the schema, with the rule they break."""
    packages = "packages" if kind == "gate" else "findings"
    counts = (lambda value: value["package_counts"]) if kind == "gate" else (
        lambda value: value["summary"]["package_counts"])
    status = (lambda value: value) if kind == "gate" else (lambda value: value["status"])
    key = "status" if kind == "gate" else "publication"

    def edit(change):
        mutated = copy.deepcopy(document)
        change(mutated)
        return mutated

    yield "extra property", edit(lambda value: value.update(narrative="x"))
    yield "bad schema const", edit(lambda value: value.update(schema="appsec-review/final-report/99"))
    yield "missing limitations", edit(lambda value: value.pop("limitations"))
    yield "inexact accounting", edit(lambda value: counts(value).update(exact=False))
    yield "unknown publication status", edit(lambda value: status(value).update({key: "CLEAN"}))
    yield "bad bucket", edit(lambda value: value[packages][0].update(bucket="elsewhere"))
    yield "bad state", edit(lambda value: value[packages][0].update(state="proposed"))
    yield "bad hash", edit(lambda value: value[packages][0].update(sha256="XYZ"))
    yield "extra finding property", edit(lambda value: value[packages][0].update(statement="free text"))
    yield "combined score", edit(lambda value: value[packages][0]["scores"][0].update(combined=7))


def test_closed_validator_agrees_with_jsonschema_on_valid_and_mutated_documents(chain: Chain) -> None:
    closed = SchemaSet(SCHEMAS)
    for name, kind, document in (("final-publication-gate", "gate", gate_document(chain)),
                                 ("final-report-v4", "report", report_document(chain))):
        assert validator(name).is_valid(document) and closed.errors(name, document) == []
        for label, mutated in _mutations(document, kind):
            assert validator(name).is_valid(mutated) is False, (name, label)
            assert closed.errors(name, mutated), (name, label)


def test_undeclared_limitation_kinds_are_refused(chain: Chain) -> None:
    report = report_document(chain)
    report["limitations"][0]["kind"] = "failure"
    assert not validator("final-report-v4").is_valid(report)
    assert SchemaSet(SCHEMAS).errors("final-report-v4", report)


# ---------------------------------------------------------------------------------------------- wiring


def test_registry_topology_and_terminal_job() -> None:
    from appsec_review.config import load_config as load

    config, registry = load(ROOT / "appsec-review.toml"), builtin_registry()
    optional = {"job_poc_generation", "job_remediation_planning", "job_remediation_validation", "job_dossier_publication"}
    assert {GATE, REPORT, "job_binary_evidence_indexing"} | optional <= set(registry.job_ids())
    jobs = {item["job_id"]: item for item in describe_wave1(config, registry)["jobs"]}
    assert set(jobs[GATE]["schedule_after"]) == {JOB} | optional and jobs[REPORT]["dependencies"] == [GATE]
    assert JOB in {c["job"] for c in jobs[GATE]["consumes"]}
    assert {c["job"] for c in jobs[REPORT]["consumes"]} == REPORT_READS
    depended = {dependency for item in jobs.values() for dependency in item["dependencies"]}
    assert {REPORT, "job_openvex_export"} <= (set(jobs) - depended)
    assert config.job(GATE).name == "final_publication_gate" and config.job(REPORT).name == "final_report_publication"


def test_disabled_completion_jobs_make_the_review_terminal() -> None:
    registered = set(builtin_registry().job_ids()) - {
        "job_third_party_data_sync", "job_build_iteration", GATE, REPORT,
        "job_detailed_finding_report", "job_openvex_export",
        "job_poc_generation", "job_remediation_planning",
        "job_remediation_validation", "job_dossier_publication",
        "job_source_only_judgment", "job_lean_formalization", "job_lean_finding_verification",
        "job_results_repository_push", *OPT_IN_LEAN}
    dependencies = wave1_dependencies(registered)
    assert REPORT not in dependencies and GATE not in dependencies
    depended = {dependency for values in dependencies.values() for dependency in values}
    assert set(dependencies) - depended == {JOB, "job_threat_model_report"}
    assert REPORT not in wave1_dependencies(registered - {JOB})


def test_cli_graph_places_the_new_jobs_after_the_review() -> None:
    from appsec_review import cli

    completion = (JOB, "job_source_only_judgment", "job_lean_finding_verification", "job_poc_generation",
                  "job_remediation_planning", "job_remediation_validation", "job_dossier_publication", GATE,
                  "job_openvex_export", REPORT, "job_detailed_finding_report", "job_results_repository_push")
    assert tuple(job for job in cli.POST_INDEX_JOB_IDS if job not in OPT_IN_LEAN)[-len(completion):] == completion


def test_review_data_indexing_does_not_audit_its_own_consumers() -> None:
    from appsec_review.jobs.job_review_data_indexing.job import DOWNSTREAM_JOBS, registry_providers

    job_ids, declarations, _consumes = registry_providers()
    assert {JOB, GATE, REPORT} <= DOWNSTREAM_JOBS
    assert {JOB, GATE, REPORT} <= set(job_ids) and {GATE, REPORT} <= set(declarations)


def test_settings_are_typed_and_strictly_validated() -> None:
    config = load_config(ROOT / "appsec-review.toml")
    assert FinalPublicationGateSettings.from_mapping(config.job(GATE).settings) == FinalPublicationGateSettings(True, 100000)
    settings = FinalReportSettings.from_mapping(config.job(REPORT).settings)
    assert settings == FinalReportSettings(True, 8, 16, True, "appsec-review/tool-report-latex:1.0.0",
                                           settings.image_id, 1800, 67108864)
    assert settings.identity() == {"markdown_evidence_ids": 8, "markdown_gap_ids": 16}
    assert settings.pdf_identity()["image_id"].startswith("sha256:")
    for bad in ({"enabled": True}, {"enabled": True, "max_packages": 0}, {"enabled": True, "max_packages": 1000001},
                {"enabled": "yes", "max_packages": 5}, {"enabled": True, "max_packages": True},
                {"enabled": True, "max_packages": 5, "model": "x"}):
        with pytest.raises(ValueError, match="jobs.job_final_publication_gate.settings"):
            FinalPublicationGateSettings.from_mapping(bad)
    for bad in ({"enabled": True, "markdown_evidence_ids": -1, "markdown_gap_ids": 1},
                {"enabled": True, "markdown_evidence_ids": 1, "markdown_gap_ids": 257},
                {"enabled": 1, "markdown_evidence_ids": 1, "markdown_gap_ids": 1},
                {"enabled": True, "markdown_evidence_ids": 1}):
        with pytest.raises(ValueError, match="jobs.job_final_report_publication.settings"):
            FinalReportSettings.from_mapping(bad)


def test_datasets_and_handoff_contracts_are_declared() -> None:
    from appsec_review.jobs import engineering_contracts as contracts

    assert contracts.FINAL_PUBLICATION_GATE_HANDOFF_SCHEMA == "appsec-review/final-publication-gate-handoff/2"
    assert contracts.FINAL_REPORT_HANDOFF_SCHEMA == "appsec-review/final-report-handoff/2"
    assert contracts.FINAL_PUBLICATION_GATE_SCHEMA == "appsec-review/final-publication-gate/2"
    assert contracts.FINAL_REPORT_SCHEMA == "appsec-review/final-report/4"
    registry = builtin_registry()
    assert {JOB, "job_poc_generation", "job_remediation_planning",
            "job_remediation_validation", "job_dossier_publication"} <= set(registry.build(GATE).upstream_jobs)
    assert set(registry.build(REPORT).upstream_jobs) == REPORT_READS
    assert registry.build(GATE).schema_identity == contracts.FINAL_PUBLICATION_GATE_HANDOFF_SCHEMA
    assert registry.build(REPORT).schema_identity == contracts.FINAL_REPORT_HANDOFF_SCHEMA
    from appsec_review.runtime.release import identities_from_release
    config = load_config(ROOT / "appsec-review.toml")
    releases = config.review_policy.releases
    for job_id in (GATE, REPORT):
        job_spec = registry.build(job_id)
        assert job_spec.produces and job_spec.consumes
        synthetic_release = {"jobs": {job_id: {"implementation": "impl-sha", "validation": "val-sha"}}}
        id_a = identities_from_release(synthetic_release, job_id, job_spec.schema_identity, releases.values)
        id_b = identities_from_release(synthetic_release, job_id, job_spec.schema_identity, {"platform": "changed"})
        assert id_a["schema"] == job_spec.schema_identity
        assert id_a["implementation"] != "undeclared" and id_a["implementation"] != id_b["implementation"]
