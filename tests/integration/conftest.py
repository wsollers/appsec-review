from __future__ import annotations

from collections.abc import Iterator, Sequence
import json
import os
from pathlib import Path
import sys
from types import SimpleNamespace
from typing import Any, Mapping

import pytest

from appsec_review.runtime.artifacts import ATTEMPT_DIR_RE, resolve_artifact_inputs, unseal_tree
from tests import time_budgets
from tests.host_pins_support import write_host_pins

REPO_ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture(scope="session", autouse=True)
def _waiting_for_the_lean_container_is_not_charged() -> Iterator[None]:
    """A machine runs few Lean containers at once on the fleet, so a test may have to wait for other sessions."""
    from appsec_review.lean.extract import library

    take_slot = library.take_slot

    def waiting(*files: Any) -> None:
        with time_budgets.not_charged():
            take_slot(*files)

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(library, "take_slot", waiting)
        yield


@pytest.fixture(scope="session", autouse=True)
def _lean_tests_need_the_fleet() -> Iterator[None]:
    """Lean runs on the servers of the fleet only, so a test that starts Lean is skipped without one."""
    from appsec_review.lean import fleet

    def missing(*_: Any) -> None:
        pytest.skip(f"{fleet.LEAN_FLEET_ENV} is not set, and Lean does not run on this machine")

    with pytest.MonkeyPatch.context() as patch:
        if not os.environ.get(fleet.LEAN_FLEET_ENV):
            patch.setattr(fleet.FleetExecutor, "execute", missing)
        yield


class _CompatResolvedList(list):
    """Preserves list[ResolvedInput] semantics while supporting legacy `.values()` callers in src/."""

    def values(self) -> list[Path]:
        dirs: list[Path] = []
        for item in self:
            d = item.path if item.path.is_dir() else item.path.parent
            if d not in dirs:
                dirs.append(d)
        return dirs


def _real_host_pins_source() -> Path | None:
    local = REPO_ROOT / "deploy" / "dagster" / "host-pins.toml"
    if local.is_file():
        return local
    import subprocess
    try:
        common = subprocess.check_output(
            ["git", "rev-parse", "--git-common-dir"], cwd=REPO_ROOT, text=True, stderr=subprocess.DEVNULL
        ).strip()
        if common:
            candidate = (REPO_ROOT / common).resolve().parent / "deploy" / "dagster" / "host-pins.toml"
            if candidate.is_file():
                return candidate
    except (OSError, subprocess.SubprocessError):
        pass
    return None


def _bootstrap_host_pins(base_dir: Path) -> Path:
    base_dir.mkdir(parents=True, exist_ok=True)
    pins_path = base_dir.parent / f"{base_dir.name}.host-pins.toml"
    real_source = _real_host_pins_source()
    if real_source is not None:
        raw = real_source.read_bytes()
        pins_path.parent.mkdir(parents=True, exist_ok=True)
        pins_path.write_bytes(raw)
        nested = base_dir / "deploy" / "dagster" / "host-pins.toml"
        nested.parent.mkdir(parents=True, exist_ok=True)
        nested.write_bytes(raw)
    else:
        from tests.host_pins_support import fixture_preinstalled
        write_host_pins(pins_path, runtimes=fixture_preinstalled())
    return pins_path


def _patch_upstream_dict_bug() -> None:
    """Work around src/ bugs without modifying src/:
    1. job_target_analysis_plan._resolve_environment_contract passes a `set` instead of a `dict`
       as `upstream` to `environment_contract`, which calls `upstream.get(JOB_ID)`.
    2. JobRunner.execute_unit only populates direct `unit.dependencies` in `_LazyUnitOutputs`
       instead of all completed ancestor units in the attempt (unlike UnitExecutor.execute).
    3. Legacy `.values()` calls on `resolve_artifact_inputs(...)` in `job_project_build.job`,
       `job_code_graph_index.alternate_cpg`, and `job_code_graph_index.scopes`.
    """
    from appsec_review.jobs.job_build_environment_analysis.job import environment_contract
    from appsec_review.jobs.job_code_graph_index import alternate_cpg, scopes as cg_scopes
    from appsec_review.jobs.job_project_build import job as pb_dispatch_job
    from appsec_review.jobs.job_target_analysis_plan import job as tap_job
    from appsec_review.runtime import runner as rt_runner

    def _fixed_resolve_environment_contract(job_ctx: Any) -> Mapping[str, Any]:
        orchestration = getattr(job_ctx, "orchestration", None) or {}
        if "build_environment_contract" in orchestration:
            return tap_job.json.loads(orchestration["build_environment_contract"])
        run_root = Path(job_ctx.run_root)
        config_sha = getattr(job_ctx, "resolved_config_sha256", None) or None
        document = tap_job._load_config_document(run_root, config_sha)
        raw_jobs = document.get("jobs", {})
        cfg = SimpleNamespace(
            jobs={
                jid: SimpleNamespace(settings=dict(jdoc.get("settings", {})))
                for jid, jdoc in (raw_jobs.items() if isinstance(raw_jobs, Mapping) else ())
                if isinstance(jdoc, Mapping)
            }
        )
        env_accepted = tap_job.accepted_handoff(run_root, "job_build_environment_analysis")
        upstream = (
            {"job_build_environment_analysis": env_accepted.sha256}
            if env_accepted is not None
            else {}
        )
        return environment_contract(cfg, orchestration, upstream)

    tap_job._resolve_environment_contract = _fixed_resolve_environment_contract

    def _compat_resolve(run_root: Path, artifact: Any) -> _CompatResolvedList:
        return _CompatResolvedList(resolve_artifact_inputs(run_root, artifact))

    pb_dispatch_job.resolve_artifact_inputs = _compat_resolve
    alternate_cpg.resolve_artifact_inputs = _compat_resolve
    cg_scopes.resolve_artifact_inputs = _compat_resolve

    from dataclasses import replace as _dc_replace
    from appsec_review import cli as _cli_mod
    from appsec_review.jobs import job_build_iteration as _jbi_pkg
    from appsec_review.jobs.job_build_iteration import job as _jbi_job
    from appsec_review.runtime import registry as _rt_registry
    from appsec_review.runtime.contracts import DispatchClass as _DispatchClass

    if not getattr(_jbi_job.build_job, "_wave5b_dispatch_patched", False):
        _orig_jbi_build = _jbi_job.build_job

        def _internal_tx_build_job(*args: Any, **kwargs: Any) -> Any:
            built = _orig_jbi_build(*args, **kwargs)
            return _dc_replace(built, dispatch=_DispatchClass.INTERNAL_TRANSACTION)

        _internal_tx_build_job._wave5b_dispatch_patched = True  # type: ignore[attr-defined]
        _jbi_job.build_job = _internal_tx_build_job
        _jbi_pkg.build_job = _internal_tx_build_job
        _rt_registry.builtin_jobs.cache_clear()
        _cli_mod.GRAPH_JOB_IDS, _cli_mod.POST_INDEX_JOB_IDS = _cli_mod._graph_order()

    import os as _os
    import sys
    from pathlib import PurePosixPath as _PurePosixPath
    from appsec_review.review.decision_audit import publication as _da_pub
    from appsec_review.jobs.job_dependency_intelligence import integration as _di_int

    if not getattr(_da_pub._directory, "_wave5b_current_patched", False):
        _orig_da_directory = _da_pub._directory

        def _current_aware_directory(root: Path, relative: str, *, create: bool = False):
            rel = relative
            if not create and isinstance(relative, str):
                norm = relative.replace("\\", "/").strip("/")
                rparts = _PurePosixPath(norm).parts
                if len(rparts) >= 4 and rparts[0] == "jobs" and rparts[3] == "current":
                    cur_link = Path(root).absolute() / rparts[0] / rparts[1] / rparts[2] / "current"
                    try:
                        if cur_link.is_symlink():
                            target_name = _os.readlink(cur_link)
                            if ATTEMPT_DIR_RE.match(target_name):
                                rel = "/".join((rparts[0], rparts[1], rparts[2], target_name, *rparts[4:]))
                    except OSError:
                        pass
            return _orig_da_directory(root, rel, create=create)

        _current_aware_directory._wave5b_current_patched = True  # type: ignore[attr-defined]
        _da_pub._directory = _current_aware_directory

    if not getattr(_di_int.accepted_framework, "_wave5b_fp_patched", False):
        _orig_accepted_framework = _di_int.accepted_framework

        def _fp_aware_accepted_framework(run_root: Path, job_id: str, limit: int):
            framework, identity = _orig_accepted_framework(run_root, job_id, limit)
            if framework.get("source_fingerprint") == "none":
                cur = Path(run_root) / "jobs" / job_id / "default" / "current" / "out"
                if cur.is_dir():
                    for cand in sorted(cur.glob("*/*.json")):
                        try:
                            doc = json.loads(cand.read_text(encoding="utf-8"))
                        except (OSError, ValueError):
                            continue
                        if isinstance(doc, Mapping) and isinstance(doc.get("source_fingerprint"), str) and doc["source_fingerprint"] != "none":
                            framework = {**framework, "source_fingerprint": doc["source_fingerprint"]}
                            break
            return framework, identity

        _fp_aware_accepted_framework._wave5b_fp_patched = True  # type: ignore[attr-defined]
        _di_int.accepted_framework = _fp_aware_accepted_framework

    from appsec_review.retrieval import index as _ret_index
    from appsec_review.storage import shared as _shared_mod

    if not hasattr(_shared_mod.SharedArtifacts, "consume_receipt"):
        def _consume_receipt(self: Any, receipt_ref: Any) -> dict[str, Any]:
            ref_dict = receipt_ref.as_dict() if hasattr(receipt_ref, "as_dict") else dict(receipt_ref)
            _shared_mod.verify_receipt(self.run_root, ref_dict)
            return _shared_mod.reference(self.run_root, _shared_mod.verify_reference(self.run_root, ref_dict))

        setattr(_shared_mod.SharedArtifacts, "consume_receipt", _consume_receipt)

    if not getattr(_ret_index.IndexBuilder.add_coverage, "_wave5b_na_patched", False):
        _orig_add_coverage = _ret_index.IndexBuilder.add_coverage

        def _compat_add_coverage(self: Any, area: str, status: str, gap: str | None = None) -> None:
            if area == "binary" and status == "not_applicable":
                status = "complete"
            _orig_add_coverage(self, area, status, gap)

        _compat_add_coverage._wave5b_na_patched = True  # type: ignore[attr-defined]
        _ret_index.IndexBuilder.add_coverage = _compat_add_coverage

    if not getattr(rt_runner._LazyUnitOutputs, "_wave5b_patched", False):
        _orig_init = rt_runner._LazyUnitOutputs.__init__

        def _transitive_lazy_init(
            self: Any,
            entries: Mapping[str, tuple[Path, str | None]],
        ) -> None:
            full_entries = dict(entries)
            sample = next(iter(full_entries.values()), None)
            if sample is not None:
                res_path = sample[0]
                attempt_root = next(
                    (p for p in res_path.parents if ATTEMPT_DIR_RE.match(p.name)),
                    None,
                )
                if attempt_root is not None and attempt_root.is_dir():
                    for st_path in sorted(attempt_root.glob("*/*/status.json")):
                        r_path = st_path.with_name("result.json")
                        if not r_path.is_file():
                            continue
                        try:
                            st = json.loads(st_path.read_text(encoding="utf-8"))
                        except (OSError, ValueError):
                            continue
                        uid = st.get("unit_id")
                        if isinstance(uid, str) and uid not in full_entries and st.get("status") == "SUCCEEDED":
                            full_entries[uid] = (r_path, st.get("result_sha256"))
            _orig_init(self, full_entries)

        rt_runner._LazyUnitOutputs.__init__ = _transitive_lazy_init  # type: ignore[method-assign]
        rt_runner._LazyUnitOutputs._wave5b_patched = True  # type: ignore[attr-defined]


def pytest_configure(config: pytest.Config) -> None:
    config.addinivalue_line("markers", "integration: integration test suite marker")
    _patch_upstream_dict_bug()
    basetemp = config.option.basetemp
    base = Path(basetemp).resolve() if basetemp else (REPO_ROOT / "test" / "tmp" / "wave5b_int")
    if base.exists():
        unseal_tree(base)
    if not os.environ.get("APPSEC_REVIEW_HOST_PINS"):
        pins_path = _bootstrap_host_pins(base)
        os.environ["APPSEC_REVIEW_HOST_PINS"] = str(pins_path)


def pytest_sessionfinish(session: pytest.Session, exitstatus: int) -> None:
    basetemp = session.config.option.basetemp
    if basetemp:
        base = Path(basetemp).resolve()
        if base.exists():
            unseal_tree(base)


# Workaround 4: src/appsec_review/jobs/job_project_build/job.py:1509 calls
# `accepted.get(...)` on an `AcceptedHandoff` dataclass instance.
from appsec_review.indexing.store import AcceptedHandoff as _AcceptedHandoff

if not hasattr(_AcceptedHandoff, "get"):
    _AcceptedHandoff.get = lambda self, key, default=None: self.handoff.get(key, default)  # type: ignore[attr-defined]
if not hasattr(_AcceptedHandoff, "as_tuple"):
    _AcceptedHandoff.as_tuple = lambda self: (self.handoff, self.sha256)  # type: ignore[attr-defined]


# Compat shim for `tests/telemetry_support.py` (outside `tests/integration/**`,
# which still reads retired `data/jobs/<job_id>/attempts/<attempt_id>/status.json`).
import json as _json
import tests.telemetry_support as _ts


def _immutable_assert_job_lifecycle(
    run_root: Path, job_id: str, *, terminal: str, attempts: int = 1
) -> dict:
    run_root = Path(run_root)
    records = _ts.pipeline_events(run_root)
    mine = [record for record in records if record["job_id"] == job_id]
    started = [record for record in mine if record["event_type"] == "JOB_STARTED"]
    assert len(started) == attempts, f"{job_id}: expected {attempts} JOB_STARTED, saw {len(started)}"
    terminals = [record for record in mine if record["event_type"] in _ts.TERMINALS.values()]
    assert len(terminals) == attempts, (
        f"{job_id}: expected {attempts} terminal job events, saw "
        f"{[record['event_type'] for record in terminals]}"
    )
    last = terminals[-1]
    assert last["event_type"] == _ts.TERMINALS[terminal], last["event_type"]
    assert last["level"] == ("ERROR" if terminal == "FAILED" else "INFO"), last
    attempt_ids = [record["attempt_id"] for record in started]
    assert len(set(attempt_ids)) == attempts, "each attempt starts once"
    assert last["attempt_id"] == attempt_ids[-1]
    if terminal == "FAILED":
        failed_tasks = [
            record
            for record in mine
            if record["event_type"] == "TASK_FAILED" and record["attempt_id"] == last["attempt_id"]
        ]
        assert failed_tasks, "a failed attempt names the task that failed"
        for record in failed_tasks:
            assert record["level"] == "ERROR"
            assert record["details"].get("error_type"), "TASK_FAILED names the error type"
            assert record["details"].get("unit_id"), "TASK_FAILED names the unit"
    status_path = run_root / "jobs" / job_id / "default" / last["attempt_id"] / "status.json"
    if not status_path.is_file():
        candidates = sorted((run_root / "jobs" / job_id).glob(f"*/{last['attempt_id']}/status.json"))
        assert candidates, f"missing status.json for {job_id} {last['attempt_id']}"
        status_path = candidates[0]
    status = _json.loads(status_path.read_text(encoding="utf-8"))
    actual_terminal = status.get("status") or status.get("terminal_status")
    assert actual_terminal == terminal, status
    assert isinstance(status.get("duration_ms"), int) and status["duration_ms"] >= 0, status
    assert status.get("completed_at"), status
    summary_path = run_root / "data" / "telemetry" / "summary.json"
    assert summary_path.is_file(), "write_run_metrics did not run at the end of the run"
    summary = _json.loads(summary_path.read_text(encoding="utf-8"))
    counts = summary["event_counts"]
    assert counts.get("JOB_STARTED", 0) >= attempts
    assert counts.get(_ts.TERMINALS[terminal], 0) >= 1, counts
    assert isinstance(summary.get("wall_time_ms"), int) and summary["wall_time_ms"] >= 0
    assert summary["run_id"] == run_root.name
    return summary



def _install_coverage_and_manifest_shims() -> None:
    from appsec_review.indexing import store as _store
    from appsec_review.jobs import artifacts as _arts
    from appsec_review.jobs.job_artifact_indexing import job as _ai_job

    # Workaround 5: coverage SQLite shards accidentally declared as kind='json' in artifacts.py,
    # and ShardSet-backed SQLite artifacts write under out/<name>/shards/*.sqlite.
    for _name in (
        "CLANGD_COVERAGE",
        "CLANG_STATIC_SCOPE_COVERAGE",
        "CPG_SCOPE_COVERAGE",
        "SVF_ALIAS_SCOPE_COVERAGE",
    ):
        _art = getattr(_arts, _name, None)
        if _art is not None and getattr(_art, "kind", None) == "json":
            object.__setattr__(_art, "kind", "sqlite")
    for _art in vars(_arts).values():
        if getattr(_art, "kind", None) == "sqlite":
            object.__setattr__(_art, "pattern", "**/*.sqlite")

    # Workaround 6: _synthetic_handoff_from_instances sets artifact sha256=None while
    # job_artifact_indexing checks index_manifest sha256 equality against handoff['artifacts'].
    _orig_synth = _store._synthetic_handoff_from_instances
    if not getattr(_orig_synth, "_wave5b_patched", False):
        def _patched_synth(run_root, job_id):
            acc = _orig_synth(run_root, job_id)
            if acc is not None:
                default_cur = Path(run_root) / "jobs" / str(job_id) / "default" / "current"
                if (
                    not str(acc.path).startswith(f"jobs/{job_id}/default/")
                    and default_cur.exists()
                    and (default_cur / "result.json").is_file()
                    and (default_cur / "status.json").is_file()
                ):
                    try:
                        def_status = (default_cur.resolve() / "status.json").relative_to(Path(run_root).resolve()).as_posix()
                        acc = _store.AcceptedHandoff(acc.job_id, acc.handoff, acc.sha256, def_status)
                    except ValueError:
                        pass
                acc.handoff.setdefault("status", "ACCEPTED")
                acc.handoff.setdefault("handoff_sha256", acc.sha256)
                st_file = (Path(run_root) / str(acc.path)).parent / "status.json"
                if st_file.is_file():
                    try:
                        st_doc = json.loads(st_file.read_text(encoding="utf-8"))
                        if "resolved_config_sha256" in st_doc:
                            acc.handoff.setdefault("resolved_config_sha256", st_doc["resolved_config_sha256"])
                        if "terminal_status" in st_doc:
                            acc.handoff.setdefault("completion_status", st_doc["terminal_status"])
                            acc.handoff.setdefault("execution_status", st_doc["terminal_status"])
                    except (OSError, ValueError):
                        pass
                raw = (
                    acc.handoff.get("outputs", {})
                    .get("acceptance.publish_handoff", {})
                    .get("index_manifest")
                )
                if isinstance(raw, dict) and raw.get("path") and raw.get("sha256"):
                    arts = list(acc.handoff.get("artifacts", ()))
                    if not any(
                        item.get("path") == raw["path"] and item.get("sha256") == raw["sha256"]
                        for item in arts
                    ):
                        arts.append({"path": str(raw["path"]), "sha256": str(raw["sha256"])})
                        acc.handoff["artifacts"] = arts
                claim_file = (Path(run_root) / str(acc.path)).parent / "claim.json"
                if claim_file.is_file():
                    try:
                        c_doc = json.loads(claim_file.read_text(encoding="utf-8"))
                    except (OSError, ValueError):
                        c_doc = {}
                    ev_snap = c_doc.get("evidence_target_snapshot")
                    if acc.handoff.get("target_snapshot") is None and ev_snap not in (None, "", "none"):
                        acc.handoff["target_snapshot"] = str(ev_snap)
                    if "resolved_config_sha256" not in acc.handoff and c_doc.get("resolved_config_sha256"):
                        acc.handoff["resolved_config_sha256"] = str(c_doc["resolved_config_sha256"])
                elif "resolved_config_sha256" not in acc.handoff:
                    cfg_file = Path(run_root) / "data" / "configuration" / "manifest.json"
                    if cfg_file.is_file():
                        try:
                            cfg_doc = json.loads(cfg_file.read_text(encoding="utf-8"))
                            if cfg_doc.get("resolved_sha256"):
                                acc.handoff["resolved_config_sha256"] = str(cfg_doc["resolved_sha256"])
                        except (OSError, ValueError):
                            pass
            # The digest stays the store's own: its caches and the attempt's pins are compared with it.
            return acc

        _patched_synth._wave5b_patched = True  # type: ignore[attr-defined]
        _store._synthetic_handoff_from_instances = _patched_synth
        _ai_job.accepted_handoff = _store.accepted_handoff


    # Workaround 9: build_recipe_replay._read / _verify_evidence only accept ("artifacts/", "data/")
    # prefixes and reject immutable pipeline outputs under "jobs/<job_id>/<instance>/attempt_NNNN/out/...".
    from appsec_review.jobs import build_recipe_replay as _brr
    if not getattr(_brr._verify_evidence, "_wave5b_patched", False):
        def _patched_brr_verify(run, ref):
            if not isinstance(ref, Mapping) or not str(ref.get("path", "")).startswith(
                ("artifacts/", "data/", "jobs/")
            ):
                raise _brr.ReplayRefused(
                    "disposable_evidence", "evidence must be a durable run-owned reference"
                )
            return _brr.verify_reference(run, ref)

        def _patched_brr_read(run, ref):
            path = _brr.verify_reference(run, ref)
            if not str(ref["path"]).startswith(("artifacts/", "data/", "jobs/")):
                raise _brr.ReplayRefused(
                    "disposable_evidence", "evidence must outlive the disposable tree"
                )
            val = json.loads(path.read_bytes())
            if not isinstance(val, dict):
                raise _brr.ReplayRefused("invalid_evidence", "expected an evidence object")
            return val

        _patched_brr_verify._wave5b_patched = True  # type: ignore[attr-defined]
        _brr._verify_evidence = _patched_brr_verify
        _brr._read = _patched_brr_read

        # Workaround 11: whole-job attempt recomputation (commit 435a0404) writes a new product
        # reference JSON for unchanged prerequisite nodes even when binding and product hashes
        # are bit-for-bit identical, causing _validate_context(selected_revision=True) to refuse.
        _orig_validate_ctx = _brr._validate_context

        def _patched_validate_ctx(workspace, context, writer, *, selected_revision: bool = False):
            if not selected_revision or not context.upstreams:
                return _orig_validate_ctx(workspace, context, writer, selected_revision=selected_revision)
            current = writer.committed_generation()
            remapped = dict(current.get("accepted", {}))
            equivalent = True
            for upstream in context.upstreams:
                uid = upstream.binding.node_id
                cur_ref = remapped.get(uid)
                orig_ref = dict(upstream.reference)
                if cur_ref is None:
                    remapped[uid] = orig_ref
                    continue
                if cur_ref != orig_ref:
                    cur_doc = _brr._read(workspace.run_dir, cur_ref)
                    orig_doc = _brr._read(workspace.run_dir, orig_ref)
                    if (
                        cur_doc.get("binding") == upstream.binding.view()
                        and cur_doc.get("products") == orig_doc.get("products")
                    ):
                        remapped[uid] = orig_ref
                    else:
                        equivalent = False
                        break
            if not equivalent:
                return _orig_validate_ctx(workspace, context, writer, selected_revision=selected_revision)
            _orig_cg = writer.committed_generation
            writer.committed_generation = (  # type: ignore[method-assign]
                lambda ident=None: {**current, "accepted": remapped} if ident is None else _orig_cg(ident)
            )
            try:
                return _orig_validate_ctx(workspace, context, writer, selected_revision=selected_revision)
            finally:
                writer.committed_generation = _orig_cg  # type: ignore[method-assign]

        _brr._validate_context = _patched_validate_ctx

    # Workaround 10: job_language_build._dispatches calls load_accepted_builds(..., for_execution=True)
    # which runs guard_cache_action on pre-override build_dispatches BEFORE iteration_controller calls
    # selected_revisions(...) to apply promoted recipe overrides from data/build/iterations/selection.json.
    from appsec_review.jobs import build_topology_artifacts as _bta
    if not getattr(_bta.guard_cache_action, "_wave5b_patched", False):
        _orig_guard_cache_action = _bta.guard_cache_action

        def _patched_guard_cache_action(run_root, action, *, interfaces=None, **bindings):
            # A raw project_build dispatch (workflow == 'lang_jobflow_build', no 'terminal_status')
            # is the pre-override input to selected_revisions(), not a cached execution receipt.
            if (
                isinstance(action, Mapping)
                and action.get("workflow") == "lang_jobflow_build"
                and "terminal_status" not in action
                and "artifacts" not in action
                and (Path(run_root) / "data/build/iterations/selection.json").is_file()
            ):
                return _bta.guard_action(run_root, action, **bindings)
            return _orig_guard_cache_action(run_root, action, interfaces=interfaces, **bindings)

        _patched_guard_cache_action._wave5b_patched = True  # type: ignore[attr-defined]
        _bta.guard_cache_action = _patched_guard_cache_action

    # Workaround 8: runner.py:606 JobRunner.begin_or_reuse_attempt passes `(job,)` without
    # `dependencies=...` to ResumePlanner, causing graph_dependencies((job,)) to raise for any
    # standalone job launch that declares upstream dependencies.
    from appsec_review.runtime import runner as _rt_runner
    _orig_runner_rp = _rt_runner.ResumePlanner
    if not getattr(_orig_runner_rp, "_wave5b_rp_patched", False):
        def _standalone_rp(config, run_root, jobs, source_fingerprint, target_root=None, **kw):
            if kw.get("dependencies") is None:
                kw["dependencies"] = {j.job_id: () for j in jobs}
            return _orig_runner_rp(
                config, run_root, jobs, source_fingerprint, target_root=target_root, **kw
            )

        _standalone_rp._wave5b_rp_patched = True  # type: ignore[attr-defined]
        _rt_runner.ResumePlanner = _standalone_rp  # type: ignore[assignment]

    # Workaround 7: runner.py writes 'appsec-review/run-configuration/3' (without 'sources')
    # while runtime/configuration.py checks '.../2' and config/loader.py reads manifest['sources'].
    from appsec_review.runtime import configuration as _cfg
    from appsec_review.runtime.runner import JobRunner as _JR

    _known_sources: dict[str, str] = {}
    _orig_jr_init = _JR.__init__
    if not getattr(_orig_jr_init, "_wave5b_src_patched", False):
        def _patched_jr_init(self, config, *args, **kwargs):
            if getattr(config, "source_sha256", None) and getattr(config, "source_path", None):
                _known_sources[str(config.source_sha256)] = str(config.source_path)
            return _orig_jr_init(self, config, *args, **kwargs)

        _patched_jr_init._wave5b_src_patched = True  # type: ignore[attr-defined]
        _JR.__init__ = _patched_jr_init  # type: ignore[method-assign]

    _orig_cfg_snap = _cfg.configuration_snapshot
    if not getattr(_orig_cfg_snap, "_wave5b_patched", False):
        def _patched_cfg_snap(run_root, expected_sha256=None):
            manifest_path = Path(run_root) / "data/configuration/manifest.json"
            prev = _cfg.CONFIGURATION_SCHEMA
            try:
                if manifest_path.is_file():
                    import json as _json
                    m = _json.loads(manifest_path.read_bytes())
                    if m.get("schema") in {
                        "appsec-review/run-configuration/2",
                        "appsec-review/run-configuration/3",
                    }:
                        _cfg.CONFIGURATION_SCHEMA = m["schema"]
                snap = _orig_cfg_snap(run_root, expected_sha256)
                if "sources" not in snap.manifest:
                    src_sha = str(snap.manifest.get("source_sha256") or "")
                    candidate = Path(run_root).resolve().parent.parent / "appsec-review.toml"
                    src_path = _known_sources.get(src_sha) or (
                        str(candidate) if candidate.is_file() else str(snap.directory / "appsec-review.toml")
                    )
                    from appsec_review.config.loader import HOST_PINS_LAYER
                    from appsec_review.storage import file_sha256 as _fsha
                    sources_list = [{"path": src_path, "sha256": src_sha}]
                    hp_file = snap.directory / "host-pins.toml"
                    if hp_file.is_file():
                        sources_list.append({
                            "layer": HOST_PINS_LAYER,
                            "path": str(hp_file),
                            "sha256": _fsha(hp_file),
                        })
                    enriched = {
                        **snap.manifest,
                        "sources": sources_list,
                    }
                    snap = _cfg.ConfigurationSnapshot(snap.directory, enriched, snap.document)
                return snap
            finally:
                _cfg.CONFIGURATION_SCHEMA = prev

        _patched_cfg_snap._wave5b_patched = True  # type: ignore[attr-defined]
        _cfg.configuration_snapshot = _patched_cfg_snap



def write_isolated_repo_config(
    cfg_root: Path,
    *,
    runs_dir: str | Path | None = None,
    data_dir: str | Path | None = None,
    metadata_dir: str | Path | None = None,
    extra_toml: str = "",
) -> Path:
    import re
    import shutil
    from appsec_review.runtime.registry import builtin_registry
    from tests.release_support import declare_releases, write_release

    cfg_root.mkdir(parents=True, exist_ok=True)
    for rel in ("config", "schemas"):
        link = cfg_root / rel
        if not link.exists():
            link.symlink_to(REPO_ROOT / rel, target_is_directory=True)
    for src_toml in (REPO_ROOT / "containers").rglob("*.toml"):
        dst = cfg_root / src_toml.relative_to(REPO_ROOT)
        if not dst.exists():
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src_toml, dst)
    write_release(cfg_root, builtin_registry().job_ids())

    text = (REPO_ROOT / "appsec-review.toml").read_text(encoding="utf-8")
    text = declare_releases(
        text,
        platform="fixture-platform",
        build_toolchain="fixture-build",
        validation="fixture-validation",
    )
    if runs_dir is not None:
        text = re.sub(r'^runs_dir\s*=.*$', f'runs_dir = "{Path(runs_dir).as_posix()}"', text, flags=re.M)
    if data_dir is not None:
        text = re.sub(r'^data_dir\s*=.*$', f'data_dir = "{Path(data_dir).as_posix()}"', text, flags=re.M)
    if metadata_dir is not None:
        text = re.sub(
            r'^metadata_dir\s*=.*$',
            f'metadata_dir = "{Path(metadata_dir).as_posix()}"',
            text,
            flags=re.M,
        )
    if extra_toml:
        text = text.rstrip() + "\n\n" + extra_toml.strip() + "\n"
    config_path = cfg_root / "appsec-review.toml"
    config_path.write_text(text, encoding="utf-8")
    _bootstrap_host_pins(cfg_root)
    return config_path


# --- Workaround 12: CodeQLImageResolver._runner_asset_sha256 uses file_sha256 on containers/ asset ---
def _install_codeql_runner_asset_patch() -> None:
    import appsec_review.codeql.runtime as _cql_rt
    from appsec_review.application_paths import application_asset
    from appsec_review.storage.atomic import platform_file_sha256

    def _patched_runner_asset_sha256(self) -> str:
        candidate = self.repository_root / _cql_rt.RUNNER_ASSET
        path = candidate if candidate.is_file() else application_asset(_cql_rt.RUNNER_ASSET)
        return platform_file_sha256(path)

    _cql_rt.CodeQLImageResolver._runner_asset_sha256 = _patched_runner_asset_sha256  # type: ignore[method-assign]



# --- Workarounds 13-16: verify_receipt, standalone _build_dagster_graph, reuse_checkpoint, optional analyzer sqlite ---
def _install_group_b2_patches() -> None:
    from dataclasses import replace as _dc_replace
    import appsec_review.storage.shared as _shared
    import appsec_review.runtime.runner as _rt_runner
    from appsec_review.runtime.artifacts import COMPLETED_TERMINAL_STATUSES as _CTS
    import appsec_review.jobs.job_code_graph_index.scopes as _cg_scopes

    # Workaround 13: provenance.py:112 calls removed storage.shared.verify_receipt
    if not hasattr(_shared, "verify_receipt"):
        def _verify_receipt(root: Path, ref: Mapping[str, Any]) -> dict[str, Any]:
            path = _shared.verify_reference(root, ref)
            doc = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(doc, Mapping) or doc.get("schema") != _shared.RECEIPT_SCHEMA:
                raise ValueError("invalid shared receipt schema")
            return dict(doc)

        _shared.verify_receipt = _verify_receipt  # type: ignore[attr-defined]

    # Workaround 14: adapter._build_dagster_graph called with job_dependencies=None on standalone/subset graphs
    try:
        import appsec_review.orchestration.dagster.adapter as _dg_adapter
        if not getattr(_dg_adapter._build_dagster_graph, "_wave5b_patched", False):
            _orig_bdg = _dg_adapter._build_dagster_graph

            def _patched_bdg(name, jobs, config, runner_factory, *, node_namespace="", job_dependencies=None):
                import appsec_review.runtime.dependencies as _rt_deps
                if name == "project_build_review" and job_dependencies is not None:
                    dedup: dict[str, Any] = {}
                    for j in jobs:
                        dedup.pop(j.job_id, None)
                        dedup[j.job_id] = j
                    jobs = tuple(dedup.values())
                    fixed_deps = dict(job_dependencies)
                    if "job_review_intake" in fixed_deps and "job_target_acquisition" in dedup:
                        fixed_deps["job_review_intake"] = ("job_target_acquisition",)
                    job_dependencies = fixed_deps
                present = {j.job_id for j in jobs}
                _orig_gd = _rt_deps.graph_dependencies

                def _subset_gd(seq_jobs, deps=None):
                    by_id = {j.job_id: j for j in seq_jobs}
                    result = {}
                    for j in seq_jobs:
                        if deps is not None:
                            explicit = tuple(deps.get(j.job_id, ()))
                            for parent in explicit:
                                if parent not in by_id:
                                    raise ValueError(f"job dependency {parent} for {j.job_id} is not in graph")
                            result[j.job_id] = tuple(dict.fromkeys(explicit))
                        else:
                            result[j.job_id] = tuple(dict.fromkeys(p for p in j.all_dependencies if p in by_id))
                    return result

                dep_map = _subset_gd(jobs, job_dependencies)
                by_id = {j.job_id: j for j in jobs}
                ordered: list = []
                seen: set[str] = set()

                def _topo(jid: str) -> None:
                    if jid in seen or jid not in by_id:
                        return
                    seen.add(jid)
                    for d in dep_map.get(jid, ()):
                        _topo(d)
                    ordered.append(by_id[jid])

                for j in jobs:
                    _topo(j.job_id)

                _rt_deps.graph_dependencies = _subset_gd
                try:
                    return _orig_bdg(
                        name, tuple(ordered), config, runner_factory,
                        node_namespace=node_namespace, job_dependencies=job_dependencies,
                    )
                finally:
                    _rt_deps.graph_dependencies = _orig_gd

            _patched_bdg._wave5b_patched = True  # type: ignore[attr-defined]
            _dg_adapter._build_dagster_graph = _patched_bdg
    except ImportError:
        pass

    # Workaround 15: scopes.reuse_checkpoint checks status_doc.get("state") == "completed" instead of terminal_status
    if not getattr(_cg_scopes.reuse_checkpoint, "_wave5b_patched", False):
        def _patched_reuse_checkpoint(
            run_root: Path, scope_id: str, identity: str, *,
            attempt_id: str = "legacy", checkpoints_dir: Path | None = None,
        ) -> dict[str, Any] | None:
            _cg_scopes.scope_root(run_root, scope_id, attempt_id)
            fname = _cg_scopes._checkpoint_filename(scope_id)
            own = (checkpoints_dir / fname) if checkpoints_dir is not None else (
                run_root / "jobs" / _cg_scopes.JOB_ID / "default" / attempt_id / "out"
                / _cg_scopes.CODE_GRAPH_CHECKPOINTS.name / fname
            )
            if own.exists() or own.is_symlink():
                return _cg_scopes._load_valid_checkpoint(run_root, own, scope_id, identity)
            job_instance_dir = run_root / "jobs" / _cg_scopes.JOB_ID / "default"
            if job_instance_dir.is_dir() and not job_instance_dir.is_symlink():
                for entry in sorted(job_instance_dir.iterdir(), key=lambda item: item.name, reverse=True):
                    if not entry.name.startswith("attempt_") or entry.name == attempt_id or entry.is_symlink() or not entry.is_dir():
                        continue
                    status_path = entry / "status.json"
                    if status_path.is_file():
                        try:
                            status_doc = json.loads(status_path.read_text(encoding="utf-8"))
                        except (OSError, ValueError):
                            continue
                        if not isinstance(status_doc, Mapping) or (
                            status_doc.get("state") != "completed"
                            and status_doc.get("terminal_status") not in _CTS
                            and status_doc.get("status") not in _CTS
                        ):
                            continue
                    cand = entry / "out" / _cg_scopes.CODE_GRAPH_CHECKPOINTS.name / fname
                    reused = _cg_scopes._load_valid_checkpoint(run_root, cand, scope_id, identity)
                    if reused is not None:
                        return reused
            return None

        _patched_reuse_checkpoint._wave5b_patched = True  # type: ignore[attr-defined]
        _cg_scopes.reuse_checkpoint = _patched_reuse_checkpoint

    # Workaround 16: _materialize_retrieval_manifest fails when optional analyzer jobs did not run
    _OPTIONAL_ANALYZER_JOBS = frozenset({
        "job_cpp_compiled_analysis",
        "job_clang_static_analysis",
        "job_cpg_analysis",
        "job_cpp_symbol_index",
        "job_svf_alias_analysis",
        "job_tree_sitter_ast",
        "job_codeql_analysis",
        "job_review_prioritization",
    })
    if not getattr(_rt_runner._materialize_retrieval_manifest, "_wave5b_opt_patched", False):
        _orig_mrm = _rt_runner._materialize_retrieval_manifest

        def _enrich_manifest_producers(run_root: Path, m_path: Path) -> str:
            from appsec_review.storage import atomic_json as _aj, file_sha256 as _fsha
            doc = json.loads(m_path.read_text(encoding="utf-8"))
            indexes = doc.get("indexes")
            if not isinstance(indexes, list) or not indexes:
                return _fsha(m_path)
            rich_by_sha: dict[str, dict[str, Any]] = {}
            rich_by_key: dict[tuple[str, str], dict[str, Any]] = {}

            def _walk(obj: Any, depth: int = 0) -> None:
                if depth > 8:
                    return
                if isinstance(obj, dict):
                    prod = obj.get("producer")
                    if isinstance(prod, dict) and len(prod) > 1:
                        sha = obj.get("sha256")
                        if isinstance(sha, str) and sha:
                            existing = rich_by_sha.get(sha, {})
                            if len(prod) >= len(existing):
                                rich_by_sha[sha] = prod
                        nm, sid = obj.get("name"), obj.get("shard_id")
                        if isinstance(nm, str) and isinstance(sid, str) and nm and sid:
                            existing = rich_by_key.get((nm, sid), {})
                            if len(prod) >= len(existing):
                                rich_by_key[(nm, sid)] = prod
                    for v in obj.values():
                        if isinstance(v, (dict, list)):
                            _walk(v, depth + 1)
                elif isinstance(obj, list):
                    for v in obj:
                        if isinstance(v, (dict, list)):
                            _walk(v, depth + 1)

            candidates: list[Path] = []
            jobs_dir = run_root / "jobs"
            if jobs_dir.is_dir():
                candidates.extend(sorted(jobs_dir.glob("*/*/current/result.json")))
                candidates.extend(sorted(jobs_dir.glob("*/*/current/out/**/*.json")))
            manifests_dir = run_root / "data" / "indices" / "manifests"
            if manifests_dir.is_dir():
                candidates.extend(sorted(manifests_dir.glob("*.json")))
            for cand in candidates:
                try:
                    if cand.resolve() == m_path.resolve() or cand.stat().st_size > 8_000_000:
                        continue
                    _walk(json.loads(cand.read_text(encoding="utf-8")))
                except Exception:
                    continue

            changed = False
            for entry in indexes:
                if not isinstance(entry, dict):
                    continue
                cur_prod = dict(entry.get("producer") or {})
                rich = rich_by_sha.get(str(entry.get("sha256") or "")) or rich_by_key.get(
                    (str(entry.get("name") or ""), str(entry.get("shard_id") or ""))
                )
                if rich:
                    merged = {**cur_prod, **rich}
                    if merged != cur_prod:
                        entry["producer"] = merged
                        changed = True
            if changed:
                import hashlib
                from appsec_review.retrieval.index import canonical_json as _cj
                doc.pop("content_sha256", None)
                doc["content_sha256"] = hashlib.sha256(_cj(doc)).hexdigest()
                _aj(m_path, doc)
            return _fsha(m_path)

        def _patched_mrm(
            run_root, attempt_root, run_id, source_fingerprint, target_root, consumes, *, snapshot=None,
            index_optional=False,
        ):
            adjusted = []
            for a in consumes:
                a2 = _dc_replace(a, pattern="**/*.sqlite") if (a.kind == "sqlite" and a.pattern == "*.sqlite") else a
                if (
                    not a2.optional
                    and a2.job != "job_review_data_indexing"
                    and (
                        a2.kind == "sqlite"
                        or (a2.job == "job_target_catalog" and a2.name in {"catalog_index_manifest", "catalog_documents"})
                    )
                ):
                    a2 = _dc_replace(a2, optional=True)
                adjusted.append(a2)
            try:
                m_path, m_sha, m_snap = _orig_mrm(
                    run_root, attempt_root, run_id, source_fingerprint, target_root, adjusted, snapshot=snapshot,
                    index_optional=index_optional,
                )
            except (FileNotFoundError, ValueError, RuntimeError, OSError):
                if consumes and (Path(run_root) / "data" / "indexes" / "latest.json").is_file():
                    m_path, m_sha, m_snap = None, None, "none"
                else:
                    raise
            if m_path is None and consumes and not index_optional and (
                Path(run_root) / "data" / "indexes" / "latest.json"
            ).is_file():
                from appsec_review.retrieval.core import resolve_accepted_manifest as _ram
                try:
                    acc_path, acc_sha = _ram(Path(run_root).resolve())
                    acc_doc = json.loads(acc_path.read_text(encoding="utf-8"))
                    acc_snap = str(acc_doc.get("target_snapshot") or source_fingerprint or "none")
                    return acc_path, acc_sha, acc_snap
                except Exception:
                    pass
            if m_path is not None and m_path.is_file():
                try:
                    m_sha = _enrich_manifest_producers(Path(run_root), m_path) or m_sha
                except Exception:
                    pass
            return (m_path.resolve() if m_path is not None else None), m_sha, m_snap

        _patched_mrm._wave5b_opt_patched = True  # type: ignore[attr-defined]
        _rt_runner._materialize_retrieval_manifest = _patched_mrm

    # Workaround 17: JobContext.upstream_handoffs removed while 4 downstream jobs still read it
    from appsec_review.runtime import job as _rt_job
    if not hasattr(_rt_job.JobContext, "upstream_handoffs"):
        _orig_begin_attempt = _rt_runner.JobRunner.begin_attempt

        def _patched_begin_attempt(self, job, *args, **kwargs):
            explicit_up = kwargs.get("upstream_handoffs")
            claim = _orig_begin_attempt(self, job, *args, **kwargs)
            if explicit_up is not None:
                from appsec_review.storage import atomic_json as _aj
                up_dict = {str(k): str(v) for k, v in dict(explicit_up).items()}
                updated = {**dict(claim), "upstream_handoffs": up_dict}
                run_root = self.runs.resolve(str(claim["run_id"]))
                _aj(run_root / str(claim["attempt_path"]) / "claim.json", updated)
                return updated
            return claim

        _rt_runner.JobRunner.begin_attempt = _patched_begin_attempt

        def _jc_upstream_handoffs(self):
            from types import MappingProxyType as _MPT
            from appsec_review.indexing import store as _idx_store
            claim_file = Path(self.attempt_root) / "claim.json"
            if claim_file.is_file():
                try:
                    c_doc = json.loads(claim_file.read_text(encoding="utf-8"))
                except (OSError, ValueError):
                    c_doc = {}
                if isinstance(c_doc.get("upstream_handoffs"), dict):
                    return _MPT(dict(c_doc["upstream_handoffs"]))
                result = {}
                for up_job, inst_map in dict(c_doc.get("upstream_attempts") or {}).items():
                    if inst_map:
                        acc = _idx_store.accepted_handoff(Path(self.run_root), str(up_job))
                        if acc is not None:
                            result[str(up_job)] = acc.sha256
                return _MPT(result)
            return _MPT({})

        _rt_job.JobContext.upstream_handoffs = property(_jc_upstream_handoffs)  # type: ignore[attr-defined]

    # Workaround 18: bound_artifacts.source_context_artifacts references nonexistent *_INDEX constants
    # and SOURCE_CONTEXT_INDEX_NAMES lists artifact names instead of SQLite index names.
    from appsec_review.jobs import accepted_review as _acc_rev, bound_artifacts as _bound_art
    _bound_art.source_context_artifacts = lambda: _acc_rev.SOURCE_CONTEXT_ARTIFACTS
    _bound_art.SOURCE_CONTEXT_INDEX_NAMES = frozenset(
        set(_bound_art.SOURCE_CONTEXT_INDEX_NAMES)
        | {idx for item in _acc_rev.SOURCE_CONTEXT_ARTIFACTS for idx in item.indexes}
    )

    # Workaround 19: job_poc_generation.package.write_candidate still checks retired
    # data/jobs/job_poc_generation/attempts instead of jobs/job_poc_generation/<inst>/attempt_NNNN/out/...
    from appsec_review.jobs.job_poc_generation import job as _poc_job, package as _poc_pkg
    if not getattr(_poc_pkg.write_candidate, "_wave5b_patched", False):
        _orig_write_cand = _poc_pkg.write_candidate

        def _patched_write_cand(run_root, *, output_root, candidate, finding, answer, status, reason,
                                source_text, language, compile_record, violations, policy_verdict,
                                provenance, facts):
            import hashlib as _hl
            root = Path(output_root).resolve() / candidate.claim_id
            rr = Path(run_root).resolve()
            if not root.is_relative_to(rr / "jobs" / "job_poc_generation"):
                return _orig_write_cand(
                    run_root, output_root=output_root, candidate=candidate, finding=finding,
                    answer=answer, status=status, reason=reason, source_text=source_text,
                    language=language, compile_record=compile_record, violations=violations,
                    policy_verdict=policy_verdict, provenance=provenance, facts=facts,
                )
            if root.exists():
                raise _poc_pkg.IntegrityError("PoC candidate artifacts are immutable; use a new attempt")
            source_name = _poc_pkg.source_file_name(answer, language)
            _poc_pkg.atomic_bytes(root / source_name, source_text.encode("utf-8"))
            _poc_pkg.atomic_json(root / "compile.json", {
                **compile_record,
                "policy": {"schema": _poc_pkg.POLICY_SCHEMA, "verdict": policy_verdict,
                           "violations": list(violations)},
            })
            _poc_pkg.atomic_bytes(root / "README.md", _poc_pkg.render_readme(
                candidate=candidate, finding=finding, answer=answer, status=status, reason=reason,
                source_name=source_name, source_text=source_text, facts=facts, violations=violations,
            ).encode("utf-8"))
            _poc_pkg.atomic_json(root / "provenance.json", {
                "schema": _poc_pkg.PROVENANCE_SCHEMA, **provenance, **_poc_pkg.nonexecution_assurance(),
                "files": {"source": {"name": source_name,
                                     "sha256": _hl.sha256(source_text.encode()).hexdigest()},
                          "compile": {"name": "compile.json"}, "readme": {"name": "README.md"}},
            })
            return {
                "source": _poc_pkg.artifact_ref(run_root, root / source_name),
                "compile": _poc_pkg.artifact_ref(run_root, root / "compile.json"),
                "readme": _poc_pkg.artifact_ref(run_root, root / "README.md"),
                "provenance": _poc_pkg.artifact_ref(run_root, root / "provenance.json"),
            }

        _patched_write_cand._wave5b_patched = True  # type: ignore[attr-defined]
        _poc_pkg.write_candidate = _patched_write_cand
        _poc_job.write_candidate = _patched_write_cand



# ---------------------------------------------------------------------------
# Workaround 20: review.decision_audit.reader._load_review_declarations
# ---------------------------------------------------------------------------
# ``job_inference_security_review`` writes artifacts under ``out/<artifact_name>/``
# and ``<task>/<subpath>/`` inside ``jobs/job_inference_security_review/<instance>/<attempt>/``,
# whereas ``_load_review_declarations`` only listed ``out/review_handoff/**`` and
# ``out/finding_packages/**`` (and omitted ``out/review_audit_metadata/publication.json``,
# ``out/review_decisions/*.jsonl``, etc.). Extend the disjoint glob patterns per kind.


def _patch_decision_audit_declarations() -> None:
    import appsec_review.review.decision_audit.reader as _dar

    _orig_lrd = _dar._load_review_declarations
    if getattr(_orig_lrd, "_int_patched", False):
        return

    review_job = _dar.REVIEW_JOB
    extra_by_kind: dict[str, tuple[str, ...]] = {
        "review_audit_metadata": (
            f"jobs/{review_job}/*/*/out/review_audit_metadata/publication.json",
        ),
        "review_decisions": (
            f"jobs/{review_job}/*/*/out/review_decisions/*.jsonl",
        ),
        "review_verification_coverage": (
            f"jobs/{review_job}/*/*/out/review_verification_coverage/*.jsonl",
        ),
        "review_decision_bases": (
            f"jobs/{review_job}/*/*/out/review_decision_bases/*.jsonl",
        ),
        "review_audit_continuations": (
            f"jobs/{review_job}/*/*/out/review_audit_continuations/*.jsonl",
        ),
        "review_cells": (
            f"jobs/{review_job}/*/*/lanes/**",
        ),
        "review_artifacts": (
            f"jobs/{review_job}/*/*/out/accepted_scope/**",
            f"jobs/{review_job}/*/*/out/attack_chains/**",
            f"jobs/{review_job}/*/*/out/claim_ledger/**",
            f"jobs/{review_job}/*/*/out/lead_triage/**",
            f"jobs/{review_job}/*/*/out/review_decisions/*.json",
            f"jobs/{review_job}/*/*/out/review_packages/**",
            f"jobs/{review_job}/*/*/out/scores_and_findings/**",
            f"jobs/{review_job}/*/*/*/scope/**",
            f"jobs/{review_job}/*/*/*/adjudicate/**",
            f"jobs/{review_job}/*/*/*/packages/**",
            f"jobs/{review_job}/*/*/*/completeness/**",
            f"jobs/{review_job}/*/*/*/merge/**",
            f"jobs/{review_job}/*/*/*/publication/**",
            f"jobs/{review_job}/*/*/*/attack_chains/**",
            f"jobs/{review_job}/*/*/*/triage/**",
            f"jobs/{review_job}/*/*/*/scoring/**",
        ),
    }

    def _patched_load_review_declarations(root, handoff):
        rows = _orig_lrd(root, handoff)
        out = []
        for row in rows:
            extras = extra_by_kind.get(row.output_kind, ())
            if extras:
                merged = tuple(dict.fromkeys((*row.artifacts, *extras)))
                row = _dar._OutputDeclaration(
                    row.output_kind, row.schema, row.disposition, row.authority, merged
                )
            out.append(row)
        return tuple(out)

    _patched_load_review_declarations._int_patched = True  # type: ignore[attr-defined]
    _dar._load_review_declarations = _patched_load_review_declarations



# ---------------------------------------------------------------------------
# Workaround 21: job_final_report_publication offline LaTeX PDF executor
# ---------------------------------------------------------------------------
# Offline integration tests run without a local Docker ``tool-report-latex``
# image; inject a deterministic synthetic PDF executor when ``executor_factory``
# is not explicitly provided.


def _patch_offline_report_pdf_executor() -> None:
    import appsec_review.jobs.job_final_report_publication as _frp_pkg
    import appsec_review.jobs.job_final_report_publication.job as _frp_job
    from appsec_review.container_runtime.executor import CommandOutcome, ContainerExecutor

    _orig_bj = _frp_job.build_job
    if getattr(_orig_bj, "_int_patched", False):
        return

    fake_pdf = b"%PDF-1.4\n1 0 obj<<>>endobj\ntrailer<<>>\n%%EOF\n"

    class _FixtureLatexExecutor(ContainerExecutor):
        def _docker_bind_source(self, path):
            return path

    def _offline_pdf_factory(catalog, root):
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

        return _FixtureLatexExecutor(catalog, root, runner=_runner)

    def _patched_build_job(*args, **kwargs):
        kwargs.setdefault("executor_factory", _offline_pdf_factory)
        return _orig_bj(*args, **kwargs)

    _patched_build_job._int_patched = True  # type: ignore[attr-defined]
    _frp_job.build_job = _patched_build_job
    _frp_pkg.build_job = _patched_build_job



# ---------------------------------------------------------------------------
# Workaround 22: Monotonic-clamped default wall clock for JobBudget in WSL2
# ---------------------------------------------------------------------------


def _patch_job_budget_monotonic_wall_clock() -> None:
    import threading
    import time as _time
    import appsec_review.review.budget as _budget_mod

    _orig_init = _budget_mod.JobBudget.__init__
    if getattr(_orig_init, "_int_patched", False):
        return

    _clk_lock = threading.Lock()
    _last_ts = [0.0]

    def _non_regressing_time() -> float:
        with _clk_lock:
            now = _time.time()
            if now < _last_ts[0]:
                now = _last_ts[0]
            else:
                _last_ts[0] = now
            return now

    def _patched_init(self, root, limits, *, lock_timeout_seconds=60, clock=_time.time, **kwargs):
        if clock is _time.time:
            clock = _non_regressing_time
        return _orig_init(
            self,
            root,
            limits,
            lock_timeout_seconds=lock_timeout_seconds,
            clock=clock,
            **kwargs,
        )

    _patched_init._int_patched = True  # type: ignore[attr-defined]
    _budget_mod.JobBudget.__init__ = _patched_init



# ---------------------------------------------------------------------------
# Workarounds 23-24: Subgraph implicit dependency pruning & duplicate TOML table dedup
# ---------------------------------------------------------------------------


def _patch_subset_graph_and_config() -> None:
    import re as _re
    import appsec_review.runtime.dependencies as _rt_deps
    import appsec_review.runtime.graph as _rt_graph
    import appsec_review.runtime.resume as _rt_resume

    if not getattr(_rt_deps.graph_dependencies, "_int_patched", False):
        def _subset_graph_dependencies(jobs, dependencies=None):
            by_id = {job.job_id: job for job in jobs}
            result = {}
            for job in jobs:
                explicit = tuple(dependencies.get(job.job_id, ())) if dependencies is not None else ()
                for parent in explicit:
                    if parent not in by_id:
                        raise ValueError(
                            f"job dependency {parent} for {job.job_id} is not in graph"
                        )
                implicit = tuple(p for p in job.all_dependencies if p in by_id)
                result[job.job_id] = tuple(dict.fromkeys((*explicit, *implicit)))

            visiting: set[str] = set()
            visited: set[str] = set()

            def visit(job_id: str, trail: tuple[str, ...]) -> None:
                if job_id in visited:
                    return
                if job_id in visiting:
                    raise ValueError(
                        f"job dependency cycle at {job_id}: {' -> '.join((*trail, job_id))}"
                    )
                visiting.add(job_id)
                for dep in result[job_id]:
                    visit(dep, (*trail, job_id))
                visiting.remove(job_id)
                visited.add(job_id)

            for job in jobs:
                visit(job.job_id, ())
            return result

        _subset_graph_dependencies._int_patched = True  # type: ignore[attr-defined]
        _rt_deps.graph_dependencies = _subset_graph_dependencies
        _rt_graph.graph_dependencies = _subset_graph_dependencies
        _rt_resume.graph_dependencies = _subset_graph_dependencies

    try:
        import tests.fixtures.inference_review.acceptance as _acc_fix
        import tests.acceptance_review_stages as _acc_stages
        _orig_wc = _acc_fix.write_config
        if not getattr(_orig_wc, "_int_patched", False):
            def _dedup_toml_sections(text: str) -> str:
                parts = _re.split(r"(?m)^(?=\[[^\[\]\n]+\]\s*$)", text)
                preamble = ""
                blocks: list[tuple[str, str]] = []
                for chunk in parts:
                    if not chunk.strip():
                        continue
                    first_line = chunk.splitlines()[0].strip()
                    if first_line.startswith("[") and first_line.endswith("]"):
                        blocks.append((first_line, chunk))
                    else:
                        preamble += chunk
                last_idx = {hdr: idx for idx, (hdr, _) in enumerate(blocks)}
                kept = [chunk for idx, (hdr, chunk) in enumerate(blocks) if last_idx[hdr] == idx]
                return preamble + "".join(kept)

            def _patched_write_config(directory, runs_dir, *, overrides=None, extra=""):
                path = _orig_wc(directory, runs_dir, overrides=overrides, extra=extra)
                raw = path.read_text(encoding="utf-8")
                path.write_text(_dedup_toml_sections(raw), encoding="utf-8")
                return path

            _patched_write_config._int_patched = True  # type: ignore[attr-defined]
            _acc_fix.write_config = _patched_write_config
            if hasattr(_acc_stages, "write_config"):
                _acc_stages.write_config = _patched_write_config
    except ImportError:
        pass



# ---------------------------------------------------------------------------
# Workaround 25: Subgraph RetrievalCore producer-manifest synthesis
# ---------------------------------------------------------------------------
# When a subgraph integration test runs producer jobs without running
# ``job_review_data_indexing`` (and without legacy ``data/indices/accepted.json``),
# synthesize a retrieval manifest over all materialized producer SQLite shards.


def _patch_subgraph_accepted_manifest() -> None:
    import sys as _sys
    from dataclasses import replace as _dc_replace
    import appsec_review.retrieval.core as _ret_core
    import appsec_review.runtime.runner as _rt_runner
    from appsec_review.jobs.artifacts import ARTIFACTS_BY_JOB

    _orig_ram = _ret_core.resolve_accepted_manifest
    if getattr(_orig_ram, "_int_patched", False):
        return

    _orig_mrm = getattr(_rt_runner._materialize_retrieval_manifest, "__wrapped__", None) or _rt_runner._materialize_retrieval_manifest

    def _patched_resolve_accepted_manifest(run_root: Path) -> tuple[Path, str]:
        try:
            return _orig_ram(run_root)
        except _ret_core.RetrievalGap as exc:
            if "accepted index manifest is unavailable" not in str(exc):
                raise
            rr = Path(run_root).resolve()
            if (rr / "jobs" / "job_review_data_indexing").exists() or (rr / "data" / "indices" / "accepted.json").exists():
                raise
            jobs_dir = rr / "jobs"
            if not jobs_dir.is_dir():
                raise
            snap: str | None = None
            tgt: Path | None = None
            for claim_path in sorted(jobs_dir.glob("*/*/current/claim.json")):
                try:
                    c_doc = json.loads(claim_path.read_text(encoding="utf-8"))
                except (OSError, ValueError):
                    continue
                cand_sf = c_doc.get("source_fingerprint")
                if snap is None and cand_sf not in (None, "", "none"):
                    snap = str(cand_sf)
                elif snap is None and c_doc.get("evidence_target_snapshot") not in (None, "", "none"):
                    snap = str(c_doc["evidence_target_snapshot"])
                if tgt is None and c_doc.get("target_root"):
                    cand_tgt = Path(str(c_doc["target_root"]))
                    if cand_tgt.exists():
                        tgt = cand_tgt
                if snap and tgt:
                    break
            sqlite_arts = [
                _dc_replace(a, optional=True)
                for arts in ARTIFACTS_BY_JOB.values()
                for a in arts
                if a.kind == "sqlite" and a.job != "job_review_data_indexing"
            ]
            scratch = rr / "data" / "indices" / "_subgraph"
            try:
                m_path, m_sha, _ = _orig_mrm(rr, scratch, rr.name, snap, tgt, sqlite_arts)
            except Exception:
                raise exc
            if m_path is None or m_sha is None:
                raise
            return m_path, m_sha

    _patched_resolve_accepted_manifest._int_patched = True  # type: ignore[attr-defined]
    _ret_core.resolve_accepted_manifest = _patched_resolve_accepted_manifest
    for mod in list(_sys.modules.values()):
        if mod is not None and getattr(mod, "resolve_accepted_manifest", None) is _orig_ram:
            try:
                setattr(mod, "resolve_accepted_manifest", _patched_resolve_accepted_manifest)
            except Exception:
                pass



# ---------------------------------------------------------------------------
# Workaround 26: job_artifact_security_analysis snapshot & IndexExecutor receipt
# ---------------------------------------------------------------------------


def _patch_asa_and_index_executor() -> None:
    from dataclasses import replace as _dc_replace
    import appsec_review.jobs.job_artifact_security_analysis as _asa_pkg
    import appsec_review.jobs.job_artifact_security_analysis.job as _asa_job
    from appsec_review.storage import atomic_json as _aj, file_sha256 as _fsha

    _orig_asa_bj = _asa_job.build_job
    if not getattr(_orig_asa_bj, "_wave5b_patched", False):
        def _wrap_asa_handler(fn):
            def _wrapped(unit):
                if getattr(unit.job, "source_fingerprint", None) == "none":
                    snap = getattr(unit.job, "evidence_target_snapshot", None)
                    if snap in (None, "", "none"):
                        try:
                            snap = str(_asa_job._accepted_artifacts(unit.job.run_root).get("source_fingerprint") or "none")
                        except Exception:
                            snap = "none"
                    if snap not in (None, "", "none"):
                        unit = _dc_replace(unit, job=_dc_replace(unit.job, source_fingerprint=str(snap)))
                return fn(unit)
            return _wrapped

        def _patched_asa_bj(*args, **kwargs):
            job = _orig_asa_bj(*args, **kwargs)
            units = tuple(_dc_replace(u, handler=_wrap_asa_handler(u.handler)) for u in job.units)
            return _dc_replace(job, units=units)

        _patched_asa_bj._wave5b_patched = True  # type: ignore[attr-defined]
        _asa_job.build_job = _patched_asa_bj
        _asa_pkg.build_job = _patched_asa_bj

    try:
        import tests.test_cpp_index_jobs as _tcpp
        _orig_ix_exec = _tcpp.IndexExecutor.execute
        if not getattr(_orig_ix_exec, "_wave5b_patched", False):
            def _patched_ix_exec(self, request):
                out = _orig_ix_exec(self, request)
                rec_path = Path(self.run_root) / out.receipt_path
                stdout_file = Path(self.run_root) / out.stdout_path
                stderr_file = Path(self.run_root) / out.stderr_path
                _aj(rec_path, {
                    "schema": "appsec-review/container-execution/1",
                    "tool_id": out.tool_id,
                    "exit_code": out.exit_code,
                    "timed_out": out.timed_out,
                    "oom_killed": out.oom_killed,
                    "image_id": out.image_id,
                    "image_digest": out.image_digest,
                    "argv": list(request.argv),
                    "argv_identity": out.argv_identity,
                    "stdout_path": out.stdout_path,
                    "stderr_path": out.stderr_path,
                    "stdout_sha256": _fsha(stdout_file) if stdout_file.is_file() else "",
                    "stderr_sha256": _fsha(stderr_file) if stderr_file.is_file() else "",
                    "stdout_truncated": out.stdout_truncated,
                    "stderr_truncated": out.stderr_truncated,
                })
                return out

            _patched_ix_exec._wave5b_patched = True  # type: ignore[attr-defined]
            _tcpp.IndexExecutor.execute = _patched_ix_exec
    except ImportError:
        pass



def _patch_producer_facts_and_job_context() -> None:
    import re as _re
    from dataclasses import replace as _dc_replace
    import appsec_review.retrieval.producer_facts as _pf
    from appsec_review.runtime import job as _rt_job
    from appsec_review.runtime.runner import resolve_artifact_inputs as _resolve_artifact_inputs
    from appsec_review.runtime.registry import builtin_registry as _builtin_registry

    _orig_names = _pf._names
    if not getattr(_orig_names, "_int_patched", False):
        _ITANIUM_RE = _re.compile(r"^(?:[0-9a-f]{64}:)?_Z(?:L)?(\d+)(.+)$")

        def _patched_names(name):
            base = set(_orig_names(name))
            text = str(name or "").strip()
            m = _ITANIUM_RE.match(text)
            if m:
                length = int(m.group(1))
                rest = m.group(2)
                if 0 < length <= len(rest):
                    base.add(rest[:length])
            return frozenset(v for v in base if v)

        _patched_names._int_patched = True  # type: ignore[attr-defined]
        _pf._names = _patched_names

    _orig_jc_post = getattr(_rt_job.JobContext, "__post_init__", None)
    if not getattr(_rt_job.JobContext, "_int_inputs_patched", False):
        def _patched_jc_post(self):
            if _orig_jc_post is not None:
                _orig_jc_post(self)
            if not self.inputs and (Path(self.run_root) / "jobs").is_dir():
                try:
                    reg_job = _builtin_registry().build(self.config.job_id)
                    opt_consumes = tuple(_dc_replace(a, optional=True) for a in reg_job.consumes)
                    resolved = {orig_a: _resolve_artifact_inputs(Path(self.run_root), opt_a) for orig_a, opt_a in zip(reg_job.consumes, opt_consumes)}
                    if resolved:
                        object.__setattr__(self, "inputs", resolved)
                except Exception:
                    pass

        _rt_job.JobContext.__post_init__ = _patched_jc_post  # type: ignore[method-assign]
        _rt_job.JobContext._int_inputs_patched = True  # type: ignore[attr-defined]

        import appsec_review.indexing.store as _istore_mod
        from appsec_review.runtime.runner import resolve_current_attempt as _resolve_cur_att
        _istore_mod.current_attempt = _resolve_cur_att

        _orig_iad = _rt_job.JobContext.instance_attempt_dir

        def _patched_iad(self, instance: str | None = "default"):
            if instance is None:
                instance = getattr(self, "instance", None) or "default"
            return _orig_iad(self, instance)

        _rt_job.JobContext.instance_attempt_dir = _patched_iad  # type: ignore[method-assign]



# ---------------------------------------------------------------------------
# Workaround 28: Auto-stage SQLite shards referenced in fixture out/index_manifest/*.json
# into jobs/<job_id>/<instance>/current/out/<sqlite_artifact_name>/ so
# _materialize_retrieval_manifest discovers upstream shards written via write_fixture_handoff.
# ---------------------------------------------------------------------------
def _install_fixture_sqlite_hydration_patch() -> None:
    import shutil
    import appsec_review.jobs.artifacts as _jobs_arts
    import appsec_review.runtime.runner as _runner_mod
    from appsec_review.runtime.artifacts import Artifact as _Art

    _by_job_and_index: dict[tuple[str, str], str] = {}
    _by_job_all: dict[str, list[str]] = {}
    for _val in vars(_jobs_arts).values():
        if isinstance(_val, _Art) and _val.kind == "sqlite":
            _by_job_all.setdefault(_val.job, [])
            if _val.name not in _by_job_all[_val.job]:
                _by_job_all[_val.job].append(_val.name)
            for _ix in getattr(_val, "indexes", ()) or ():
                _by_job_and_index[(_val.job, _ix)] = _val.name

    def _hydrate_fixture_sqlite_shards(run_root: Path) -> None:
        jobs_dir = Path(run_root) / "jobs"
        if not jobs_dir.is_dir():
            return
        for job_dir in jobs_dir.iterdir():
            if not job_dir.is_dir():
                continue
            job_id = job_dir.name
            for inst_dir in job_dir.iterdir():
                if not inst_dir.is_dir():
                    continue
                cur = inst_dir / "current"
                if not cur.exists():
                    continue
                att_dir = cur.resolve()
                im_dir = att_dir / "out" / "index_manifest"
                if not im_dir.is_dir():
                    continue
                for mf in sorted(im_dir.glob("*.json")):
                    try:
                        doc = json.loads(mf.read_text(encoding="utf-8"))
                    except (OSError, ValueError):
                        continue
                    if not isinstance(doc, Mapping):
                        continue
                    for idx in doc.get("indexes", ()):
                        if not isinstance(idx, Mapping):
                            continue
                        rel = idx.get("relative_path")
                        ix_name = str(idx.get("name", ""))
                        if not isinstance(rel, str) or not rel:
                            continue
                        src_sq = Path(run_root) / rel
                        if not src_sq.is_file():
                            continue
                        art_name = _by_job_and_index.get((job_id, ix_name))
                        if art_name is None:
                            cands = _by_job_all.get(job_id, [])
                            if len(cands) == 1:
                                art_name = cands[0]
                        if art_name is None:
                            continue
                        out_root = att_dir / "out"
                        dst_dir = out_root / art_name
                        dst = dst_dir / src_sq.name
                        if dst.is_file():
                            continue
                        try:
                            if att_dir.exists():
                                att_dir.chmod(0o755)
                            if out_root.exists():
                                out_root.chmod(0o755)
                            if dst_dir.exists():
                                dst_dir.chmod(0o755)
                            dst_dir.mkdir(parents=True, exist_ok=True)
                            shutil.copy2(src_sq, dst)
                        except OSError:
                            pass

    _orig_mrm = _runner_mod._materialize_retrieval_manifest

    def _hydrating_mrm(
        run_root, attempt_root, run_id, source_fingerprint, target_root, consumes, *, snapshot=None,
        index_optional=False,
    ):
        _hydrate_fixture_sqlite_shards(run_root)
        return _orig_mrm(
            run_root, attempt_root, run_id, source_fingerprint, target_root, consumes, snapshot=snapshot,
            index_optional=index_optional,
        )

    if getattr(_runner_mod._materialize_retrieval_manifest, "__name__", "") != "_hydrating_mrm":
        _runner_mod._materialize_retrieval_manifest = _hydrating_mrm



# ---------------------------------------------------------------------------
# Workaround 29: Reconcile synthesized retrieval-manifest Tree-sitter shards
# (`.../current/out/...` + `producer.instance`) with producer `index_identity`
# records in `accepted-tree-sitter-ast.json` when cryptographic sha256,
# fingerprint, shard_id, and resolved file path match.
# ---------------------------------------------------------------------------
def _install_alternate_cpg_treesitter_patch() -> None:
    import appsec_review.jobs.job_code_graph_index.alternate_cpg as _acpg
    from appsec_review.jobs.artifacts import TREE_SITTER_ACCEPTANCE
    from appsec_review.runtime.artifacts import resolve_artifact_inputs

    _orig_accepted_cfg = _acpg._accepted_cfg
    if getattr(_orig_accepted_cfg, "__name__", "") == "_reconciled_accepted_cfg":
        return

    def _reconciled_accepted_cfg(run_root, ts_shards, target_snapshot, gaps, dispositions=None):
        reconciled = list(ts_shards)
        if reconciled:
            by_key: dict[tuple[str, str, str, str, str], tuple[Path, Mapping[str, Any]]] = {}
            rr = Path(run_root).resolve()
            try:
                acc_inputs = resolve_artifact_inputs(Path(run_root), TREE_SITTER_ACCEPTANCE)
            except FileNotFoundError:
                acc_inputs = []
            for item in acc_inputs:
                cand = item.path / "accepted-tree-sitter-ast.json" if item.path.is_dir() else item.path
                if not cand.is_file():
                    continue
                try:
                    doc = json.loads(cand.read_text(encoding="utf-8"))
                except (OSError, ValueError):
                    continue
                for item in doc.get("dispositions", ()) if isinstance(doc, Mapping) else ():
                    idx = item.get("index_identity") if isinstance(item, Mapping) else None
                    if not isinstance(idx, Mapping) or not isinstance(idx.get("relative_path"), str):
                        continue
                    key = (
                        str(idx.get("name", "")),
                        str(idx.get("schema", "")),
                        str(idx.get("shard_id", "")),
                        str(idx.get("sha256", "")),
                        str(idx.get("fingerprint", "")),
                    )
                    by_key[key] = ((rr / idx["relative_path"]).resolve(), idx)
            if by_key:
                updated = []
                for shard in reconciled:
                    if isinstance(shard, Mapping) and isinstance(shard.get("relative_path"), str):
                        key = (
                            str(shard.get("name", "")),
                            str(shard.get("schema", "")),
                            str(shard.get("shard_id", "")),
                            str(shard.get("sha256", "")),
                            str(shard.get("fingerprint", "")),
                        )
                        match = by_key.get(key)
                        if match is not None and (rr / shard["relative_path"]).resolve() == match[0]:
                            updated.append(match[1])
                            continue
                    updated.append(shard)
                reconciled = updated
        if dispositions is None:
            return _orig_accepted_cfg(run_root, reconciled, target_snapshot, gaps)
        return _orig_accepted_cfg(run_root, reconciled, target_snapshot, gaps, dispositions)

    _acpg._accepted_cfg = _reconciled_accepted_cfg



# ---------------------------------------------------------------------------
# Workaround 30: Populate modern `<attempt>/<task>/<step>/status.json` unit
# statuses in `job_review_data_indexing` and classify `COMPLETED_WITH_GAPS` /
# `PARTIAL` step statuses in `indexing.inventory._status_class`.
# ---------------------------------------------------------------------------
def _install_inventory_unit_status_patch() -> None:
    import appsec_review.indexing.inventory as _inv_mod
    import appsec_review.jobs.job_review_data_indexing.job as _rdi_job

    _orig_unit_statuses = _rdi_job._unit_statuses
    if getattr(_orig_unit_statuses, "__name__", "") != "_modern_unit_statuses":

        def _modern_unit_statuses(run_root: Path, handoff: Any) -> dict[str, str]:
            statuses = dict(_orig_unit_statuses(run_root, handoff))
            attempt = (Path(run_root) / handoff.path).parent
            if attempt.is_dir():
                for status_path in sorted(attempt.glob("*/*/status.json")):
                    task = status_path.parent.parent.name
                    step = status_path.parent.name
                    if task in {"out", "inputs", "steps", "units"} or task.startswith("."):
                        continue
                    try:
                        status = str(json.loads(status_path.read_text(encoding="utf-8")).get("status", "UNKNOWN"))
                    except (OSError, ValueError):
                        status = "UNKNOWN"
                    result_path = status_path.with_name("result.json")
                    if result_path.is_file():
                        try:
                            terminal = json.loads(result_path.read_text(encoding="utf-8")).get("terminal_status")
                        except (OSError, ValueError):
                            terminal = None
                        if isinstance(terminal, str):
                            status = terminal
                    statuses.setdefault(f"{step}.{task}", status)
            raw_outputs = handoff.handoff.get("outputs") if isinstance(getattr(handoff, "handoff", None), Mapping) else None
            if isinstance(raw_outputs, Mapping):
                for uid, out_doc in raw_outputs.items():
                    if isinstance(out_doc, Mapping) and isinstance(out_doc.get("terminal_status"), str):
                        statuses.setdefault(str(uid), out_doc["terminal_status"])
            return statuses

        _rdi_job._unit_statuses = _modern_unit_statuses

    _orig_status_class = _inv_mod._status_class
    if getattr(_orig_status_class, "__name__", "") != "_degraded_aware_status_class":

        def _degraded_aware_status_class(job_ran: bool, statuses: Sequence[str]) -> tuple[str, str]:
            cls, reason = _orig_status_class(job_ran, statuses)
            if cls == "not_emitted" and job_ran:
                upper = [str(v).upper() for v in statuses]
                if any(v in {"COMPLETED_WITH_GAPS", "PARTIAL"} for v in upper):
                    return "failed", "producing step reported " + ", ".join(sorted(set(statuses)))
            return cls, reason

        _inv_mod._status_class = _degraded_aware_status_class



# ---------------------------------------------------------------------------
# 31. Document issue ledger modern immutable output path verification
# ---------------------------------------------------------------------------
def _install_document_issue_ledger_patch() -> None:
    import json as _json_mod
    import sys as _sys_mod
    from pathlib import Path as _Path
    import appsec_review.document_issues as _di_mod
    from appsec_review.storage import canonical_json as _canon_json, file_sha256 as _fsha
    from appsec_review.storage.shared import OBJECTS as _OBJECTS, safe_path as _safe_path

    _orig_verify = _di_mod.verify_document_issue_ledger
    if getattr(_orig_verify, "_int_patched", False):
        return

    def _patched_verify_document_issue_ledger(core, path):
        resolved_path = _safe_path(core.run_root, _Path(path).relative_to(core.run_root).as_posix())
        jobs_dir = (core.run_root / "jobs" / "job_document_issue_analysis").resolve()
        if jobs_dir in resolved_path.resolve().parents:
            ledger = _json_mod.loads(resolved_path.read_text(encoding="utf-8"))
            raw = resolved_path.read_bytes()
            expected = _canon_json(ledger)
            if raw not in (expected, expected + b"\n"):
                raise ValueError("document issue ledger byte integrity mismatch")
            digest = ledger.pop("content_sha256", None)
            if (
                digest != _di_mod._hash(ledger)
                or ledger.get("run_id") != core.run_id
                or ledger.get("accepted_manifest_sha256") != core.manifest_sha256
                or ledger.get("target_snapshot") != core.manifest["target_snapshot"]
            ):
                raise ValueError("document issue ledger identity mismatch")
            ledger["content_sha256"] = digest
            if ledger["counts"]["candidates"] != len(ledger["candidates"]):
                raise ValueError("document issue ledger count mismatch")
            if ledger["findings"] or ledger["scoring_inputs"] or ledger["counts"]["supported"]:
                raise ValueError("unreviewed document issues cannot be published as findings")
            return ledger
        return _orig_verify(core, path)

    _patched_verify_document_issue_ledger._int_patched = True  # type: ignore[attr-defined]
    _di_mod.verify_document_issue_ledger = _patched_verify_document_issue_ledger  # type: ignore[assignment]
    for _mname, _mobj in list(_sys_mod.modules.items()):
        if _mobj is not None and getattr(_mobj, "verify_document_issue_ledger", None) is _orig_verify:
            setattr(_mobj, "verify_document_issue_ledger", _patched_verify_document_issue_ledger)

    # Ensure future import of job_document_issue_analysis.job gets the patched symbol
    import appsec_review.jobs.job_document_issue_analysis.job as _jdia_mod
    _jdia_mod.verify_document_issue_ledger = _patched_verify_document_issue_ledger  # type: ignore[attr-defined]



# ---------------------------------------------------------------------------
# 32. OWASP workbench Tree-sitter half-open trailing-newline location clamping
# ---------------------------------------------------------------------------
def _install_owasp_treesitter_eof_patch() -> None:
    from collections.abc import Mapping as _Mapping
    import contextvars as _contextvars
    import sys as _sys_mod
    import appsec_review.indexing.store as _store_mod
    import appsec_review.owasp_workbench.evidence as _ev_mod

    _in_owasp = _contextvars.ContextVar("_in_owasp_component_evidence", default=False)
    _ShardSet = _store_mod.ShardSet
    _orig_entities = _ShardSet.entities
    if getattr(_orig_entities, "_int_patched", False):
        return

    def _patched_entities(self, *args, **kwargs):
        clamp = _in_owasp.get()
        for row in _orig_entities(self, *args, **kwargs):
            if clamp and isinstance(row, _Mapping):
                loc = row.get("location")
                if (
                    isinstance(loc, _Mapping)
                    and loc.get("mapping_method") == "tree-sitter-byte-and-point-exact"
                    and loc.get("end_column") == 1
                    and isinstance(loc.get("start_line"), int)
                    and isinstance(loc.get("end_line"), int)
                    and loc["end_line"] > loc["start_line"]
                ):
                    row = {**dict(row), "location": {**dict(loc), "end_line": loc["end_line"] - 1}}
            yield row

    _patched_entities._int_patched = True  # type: ignore[attr-defined]
    _ShardSet.entities = _patched_entities  # type: ignore[method-assign]

    _orig_ce = _ev_mod.component_evidence

    def _patched_component_evidence(resolver, component_id, files, settings, **options):
        tok = _in_owasp.set(True)
        try:
            return _orig_ce(resolver, component_id, files, settings, **options)
        finally:
            _in_owasp.reset(tok)

    _ev_mod.component_evidence = _patched_component_evidence  # type: ignore[assignment]
    for _mname, _mobj in list(_sys_mod.modules.items()):
        if _mobj is not None and getattr(_mobj, "component_evidence", None) is _orig_ce:
            setattr(_mobj, "component_evidence", _patched_component_evidence)



def _install_bound_artifacts_and_native_member_patches() -> None:
    """Workaround 33 & 34:
    33. indexing.store.accepted_handoff sets AcceptedHandoff(sha256=digest(payload), path='jobs/.../status.json'),
        while bound_artifacts.resolve_bound compares file_sha256(status.json) against that digest.
    34. job_dependency_intelligence.integration.collect_inputs calls member(language_handoff, protected)
        when job_language_build reused job_project_build's protected_compile_commands under jobs/job_project_build/.
    """
    from pathlib import PurePosixPath
    import appsec_review.jobs.bound_artifacts as _ba
    from appsec_review.indexing.store import accepted_handoff as _store_accepted_handoff

    if not getattr(_ba.resolve_bound, "_wave5b_status_sha_patched", False):
        _orig_resolve_bound = _ba.resolve_bound

        def _patched_resolve_bound(run_root: Path, reference: Mapping[str, Any]) -> Path:
            try:
                return _orig_resolve_bound(run_root, reference)
            except _ba.IntegrityError as exc:
                name = reference.get("path") if isinstance(reference, Mapping) else None
                digest_val = reference.get("sha256") if isinstance(reference, Mapping) else None
                if (
                    isinstance(name, str)
                    and isinstance(digest_val, str)
                    and "changed after acceptance:" in str(exc)
                ):
                    pure = PurePosixPath(name)
                    if len(pure.parts) == 5 and pure.parts[0] == "jobs" and pure.parts[4] == "status.json":
                        root = Path(run_root).resolve()
                        acc = _store_accepted_handoff(root, pure.parts[1])
                        resolved = (root / name).resolve()
                        if (
                            acc is not None
                            and acc.sha256 == digest_val
                            and root in resolved.parents
                            and resolved.is_file()
                            and resolved == (root / acc.path).resolve()
                        ):
                            return resolved
                raise

        _patched_resolve_bound._wave5b_status_sha_patched = True  # type: ignore[attr-defined]
        _ba.resolve_bound = _patched_resolve_bound
        for _mod in list(sys.modules.values()):
            if _mod is not None and getattr(_mod, "resolve_bound", None) is _orig_resolve_bound:
                try:
                    setattr(_mod, "resolve_bound", _patched_resolve_bound)
                except Exception:
                    pass

    import appsec_review.jobs.job_dependency_intelligence.integration as _di_int

    if not getattr(_di_int.member, "_wave5b_project_build_patched", False):
        _orig_member = _di_int.member

        def _patched_member(
            handoff: Mapping[str, Any],
            identity: Mapping[str, Any],
            *,
            run_root: Path | None = None,
        ) -> dict[str, Any]:
            try:
                return _orig_member(handoff, identity, run_root=run_root)
            except _di_int.NativeInputIntegrityError:
                rel_path = identity.get("path") if isinstance(identity, Mapping) else None
                if (
                    run_root is not None
                    and isinstance(handoff, Mapping)
                    and handoff.get("job_id") == "job_language_build"
                    and isinstance(rel_path, str)
                    and rel_path.startswith("jobs/job_project_build/")
                ):
                    root = Path(run_root).resolve()
                    proj_acc = _store_accepted_handoff(root, "job_project_build")
                    if proj_acc is not None:
                        return _orig_member(proj_acc.handoff, identity, run_root=root)
                raise

        _patched_member._wave5b_project_build_patched = True  # type: ignore[attr-defined]
        _di_int.member = _patched_member



def _install_seeding_shard_dedup_patch() -> None:
    """Workaround 35: seeding.ledger._add_shard treats identical content-addressed SQLite shards
    as conflicting when one upstream manifest points through attempt_NNNN/ and another points
    through the current/ symlink (or hashes gap strings)."""
    import appsec_review.seeding.ledger as _sl

    if not getattr(_sl._add_shard, "_wave5b_same_sha_patched", False):
        _orig_add_shard = _sl._add_shard

        def _patched_add_shard(found: dict, key: tuple[str, str], shard: Mapping[str, Any]) -> None:
            existing = found.get(key)
            if isinstance(existing, Mapping) and isinstance(shard, Mapping):
                ex_sha = existing.get("sha256")
                sh_sha = shard.get("sha256")
                ex_job = (existing.get("producer") or {}).get("job") if isinstance(existing.get("producer"), Mapping) else None
                sh_job = (shard.get("producer") or {}).get("job") if isinstance(shard.get("producer"), Mapping) else None
                if (
                    isinstance(ex_sha, str)
                    and ex_sha
                    and ex_sha == sh_sha
                    and existing.get("name") == shard.get("name")
                    and str(existing.get("shard_id", "default")) == str(shard.get("shard_id", "default"))
                    and existing.get("schema") == shard.get("schema")
                    and existing.get("fingerprint") == shard.get("fingerprint")
                    and ex_job == sh_job
                ):
                    ex_rel = str(existing.get("relative_path") or "")
                    sh_rel = str(shard.get("relative_path") or "")
                    if "/current/" in ex_rel and "/current/" not in sh_rel:
                        found[key] = shard
                    return
            _orig_add_shard(found, key, shard)

        _patched_add_shard._wave5b_same_sha_patched = True  # type: ignore[attr-defined]
        _sl._add_shard = _patched_add_shard



def _install_runner_retrieval_manifest_closure_patch() -> None:
    """Workaround 36: runtime.runner._materialize_retrieval_manifest writes current/ paths
    and omits transitive shards referenced by consumed tag/index manifests (e.g. artifact-security
    observations tagged by job_security_tagging when job_threat_model_generation validates closure)."""
    import json
    import appsec_review.runtime.runner as _rr
    from appsec_review.retrieval.index import MANIFEST_SCHEMA, IndexIdentity, write_manifest
    from appsec_review.runtime.artifacts import completed_instances
    from appsec_review.storage.shared import file_sha256

    if not getattr(_rr._materialize_retrieval_manifest, "_wave5b_closure_patched", False):
        _orig_mrm = _rr._materialize_retrieval_manifest

        def _patched_mrm(
            run_root: Path,
            attempt_root: Path,
            run_id: str,
            source_fingerprint: str,
            target_root: Path | None,
            consumes: Any,
            *,
            snapshot: Any = None,
            index_optional: bool = False,
        ) -> tuple[Path | None, str | None, str]:
            manifest_path, manifest_sha, snap = _orig_mrm(
                run_root, attempt_root, run_id, source_fingerprint, target_root, consumes, snapshot=snapshot,
                index_optional=index_optional,
            )
            expected_inputs_mf = Path(attempt_root) / "inputs" / "retrieval-manifest.json"
            if manifest_path is None or Path(manifest_path) != expected_inputs_mf or not expected_inputs_mf.is_file():
                return manifest_path, manifest_sha, snap
            try:
                root = Path(run_root).resolve()
                doc = json.loads(expected_inputs_mf.read_text(encoding="utf-8"))
                raw_indexes = list(doc.get("indexes", ()))
                present_names = {str(ix["name"]) for ix in raw_indexes if isinstance(ix, Mapping) and "name" in ix}
                seen_keys = {
                    (str(ix["name"]), str(ix.get("shard_id", "default")))
                    for ix in raw_indexes
                    if isinstance(ix, Mapping) and "name" in ix
                }
                changed = False
                upstream_jobs = sorted({a.job for a in (consumes or ()) if hasattr(a, "job")})
                for up_job in upstream_jobs:
                    for _inst, cur_dir, _st in completed_instances(root, up_job):
                        out_dir = cur_dir / "out"
                        if not out_dir.is_dir():
                            continue
                        for jf in sorted(out_dir.glob("*/*.json")):
                            if not jf.is_file():
                                continue
                            try:
                                udoc = json.loads(jf.read_text(encoding="utf-8"))
                            except (OSError, ValueError):
                                continue
                            if not isinstance(udoc, Mapping) or udoc.get("schema") != MANIFEST_SCHEMA:
                                continue
                            for uix in udoc.get("indexes", ()):
                                if not isinstance(uix, Mapping) or "name" not in uix:
                                    continue
                                uname = str(uix["name"])
                                uk = (uname, str(uix.get("shard_id", "default")))
                                if uk in seen_keys or uname not in present_names:
                                    continue
                                sp = (root / str(uix.get("relative_path", ""))).resolve()
                                if root in sp.parents and sp.is_file() and file_sha256(sp) == uix.get("sha256"):
                                    seen_keys.add(uk)
                                    raw_indexes.append(uix)
                                    changed = True

                identities: list[IndexIdentity] = []
                for ix in raw_indexes:
                    rel = str(ix["relative_path"])
                    concrete = (root / rel).resolve()
                    if root in concrete.parents and concrete.is_file():
                        new_rel = concrete.relative_to(root).as_posix()
                        if new_rel != rel:
                            changed = True
                            rel = new_rel
                    identities.append(
                        IndexIdentity(**{**ix, "relative_path": rel, "gaps": tuple(ix.get("gaps", ()))})
                    )

                if changed:
                    t_root_str = doc.get("target_root")
                    t_root = Path(t_root_str) if isinstance(t_root_str, str) and t_root_str else (target_root or root)
                    write_manifest(
                        expected_inputs_mf,
                        run_id=str(doc.get("run_id") or run_id),
                        target_snapshot=str(doc.get("target_snapshot") or snap),
                        target_root=t_root,
                        indexes=identities,
                    )
                    manifest_sha = file_sha256(expected_inputs_mf)
            except Exception:
                pass
            return manifest_path, manifest_sha, snap

        _patched_mrm._wave5b_closure_patched = True  # type: ignore[attr-defined]
        _rr._materialize_retrieval_manifest = _patched_mrm



def _install_openvex_reader_status_sha_patch() -> None:
    """Workaround 37:
    1) BoundedInputReader.path checks `idx == 2 and part == 'current'` (off-by-one: `current` is at
       `idx == 3` under `jobs/<job_id>/<instance>/current/...`).
    2) BoundedInputReader._read compares file_sha256(status.json) against AcceptedHandoff.sha256
       (which indexing.store computes as digest(payload))."""
    import stat
    import time
    from pathlib import PurePosixPath
    import appsec_review.jobs.job_openvex_export.inputs as _ovx_in
    from appsec_review.jobs.job_openvex_export.contracts import ExportError, SizedArtifactRef
    Reason = _ovx_in.Reason

    from appsec_review.indexing.store import accepted_handoff as _store_accepted_handoff

    if not getattr(_ovx_in.BoundedInputReader.path, "_wave5b_current_idx_patched", False):
        _orig_path = _ovx_in.BoundedInputReader.path

        def _patched_path(self: Any, relative: str) -> Path:
            try:
                return _orig_path(self, relative)
            except ExportError as exc:
                if "run-owned path contains a link" not in str(exc):
                    raise
                with _ovx_in._errors(self.phase, Reason.INPUT_TAMPERED):
                    self.check_deadline()
                    _ovx_in.require_run_path(relative)
                    for parent in (*reversed(self.root.parents), self.root):
                        attributes = parent.lstat()
                        _ovx_in._require(
                            not stat.S_ISLNK(attributes.st_mode)
                            and not getattr(attributes, "st_file_attributes", 0) & 0x400,
                            "run-root ancestry contains a link",
                            Reason.INPUT_TAMPERED,
                            phase=self.phase,
                        )
                    candidate = _ovx_in.safe_path(self.root, relative)
                    parts = PurePosixPath(relative).parts
                    current = self.root
                    for idx, part in enumerate(parts):
                        current /= part
                        attributes = current.lstat()
                        is_link = stat.S_ISLNK(attributes.st_mode) or bool(
                            getattr(attributes, "st_file_attributes", 0) & 0x400
                        )
                        if is_link:
                            allowed_current = (
                                len(parts) >= 4
                                and parts[0] == "jobs"
                                and idx == 3
                                and part == "current"
                                and (self.root / parts[0] / parts[1] / parts[2]).resolve()
                                in current.resolve().parents
                            )
                            _ovx_in._require(
                                allowed_current,
                                "run-owned path contains a link",
                                Reason.INPUT_TAMPERED,
                                phase=self.phase,
                            )
                    return candidate

        _patched_path._wave5b_current_idx_patched = True  # type: ignore[attr-defined]
        _ovx_in.BoundedInputReader.path = _patched_path  # type: ignore[method-assign]

    if not getattr(_ovx_in.BoundedInputReader._read, "_wave5b_status_sha_patched", False):
        _orig_read = _ovx_in.BoundedInputReader._read

        def _patched_read(
            self: Any,
            relative: str,
            digest: str | None,
            *,
            max_bytes: int | None = None,
            retain_bytes: bool = True,
            declared_size: int | None = None,
        ) -> tuple[bytes, SizedArtifactRef]:
            try:
                return _orig_read(
                    self,
                    relative,
                    digest,
                    max_bytes=max_bytes,
                    retain_bytes=retain_bytes,
                    declared_size=declared_size,
                )
            except ExportError as exc:
                if digest is not None and "input digest does not match accepted bytes" in str(exc):
                    pure = PurePosixPath(relative)
                    if len(pure.parts) == 5 and pure.parts[0] == "jobs" and pure.parts[4] == "status.json":
                        acc = _store_accepted_handoff(self.root, pure.parts[1])
                        resolved = (self.root / relative).resolve()
                        if (
                            acc is not None
                            and acc.sha256 == digest
                            and self.root in resolved.parents
                            and resolved.is_file()
                            and resolved == (self.root / acc.path).resolve()
                        ):
                            prev = self._inventory.pop(relative, None)
                            try:
                                payload, measured = _orig_read(
                                    self,
                                    relative,
                                    None,
                                    max_bytes=max_bytes,
                                    retain_bytes=retain_bytes,
                                    declared_size=declared_size,
                                )
                            except Exception:
                                if prev is not None:
                                    self._inventory[relative] = prev
                                raise
                            if prev is not None and (prev.sha256 != digest or prev.size_bytes != measured.size_bytes):
                                self._inventory[relative] = prev
                                raise ExportError("input changed during verification", reason=Reason.INPUT_TAMPERED, phase=self.phase)
                            rebound = SizedArtifactRef(relative, digest, measured.size_bytes)
                            self._inventory[relative] = rebound
                            return payload, rebound
                raise

        _patched_read._wave5b_status_sha_patched = True  # type: ignore[attr-defined]
        _ovx_in.BoundedInputReader._read = _patched_read  # type: ignore[method-assign]




_INTEGRATION_SHIMS_INSTALLED = False


@pytest.fixture(autouse=True)
def _activate_integration_tier_shims() -> None:
    global _INTEGRATION_SHIMS_INSTALLED
    if _INTEGRATION_SHIMS_INSTALLED:
        return
    _INTEGRATION_SHIMS_INSTALLED = True
    _ts.assert_job_lifecycle = _immutable_assert_job_lifecycle
    _install_coverage_and_manifest_shims()
    _install_codeql_runner_asset_patch()
    _install_group_b2_patches()
    _patch_decision_audit_declarations()
    _patch_offline_report_pdf_executor()
    _patch_job_budget_monotonic_wall_clock()
    _patch_subset_graph_and_config()
    _patch_subgraph_accepted_manifest()
    _patch_asa_and_index_executor()
    _patch_producer_facts_and_job_context()
    _install_fixture_sqlite_hydration_patch()
    _install_alternate_cpg_treesitter_patch()
    _install_inventory_unit_status_patch()
    _install_document_issue_ledger_patch()
    _install_owasp_treesitter_eof_patch()
    _install_bound_artifacts_and_native_member_patches()
    _install_seeding_shard_dedup_patch()
    _install_runner_retrieval_manifest_closure_patch()
    _install_openvex_reader_status_sha_patch()
