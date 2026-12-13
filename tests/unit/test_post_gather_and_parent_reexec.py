"""Focused unit regressions for post-gather validation-snapshot consumers and parent re-execution."""
from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import pickle
from pathlib import Path
import stat
from types import SimpleNamespace
import typing

import pytest

from appsec_review.indexing.products_base import Row
from appsec_review.jobs.job_openvex_export import contracts as ovx_contracts
from appsec_review.jobs.job_openvex_export import inputs as ovx_inputs
from appsec_review.jobs.job_openvex_export.settings import OpenVexExportSettings
from appsec_review.review import behavior as review_behavior
from appsec_review.review_packages import _build_document_subject_resolver
from appsec_review.runtime.repair import CODE_SERVER_INFO_TAG, code_server_worker_status
from appsec_review.storage import atomic_json, canonical_json, file_sha256
from appsec_review.storage.validation import validation_scope
from appsec_review.storage.validation_snapshot import FileValidationRecord, ValidationSnapshot


def _load_reexecute_module():
    repo_root = Path(__file__).resolve().parents[2]
    path = repo_root / "deploy/dagster/bin/reexecute_run.py"
    spec = importlib.util.spec_from_file_location("_test_reexecute_run", path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _file_record(rel_path: str, domain: str, path: Path, sha256: str) -> FileValidationRecord:
    st = path.lstat()
    return FileValidationRecord(
        path=rel_path,
        domain=domain,
        resolved_rel_path=rel_path,
        sha256=sha256,
        size_bytes=st.st_size,
        mtime_ns=st.st_mtime_ns,
        ctime_ns=st.st_ctime_ns,
        dev=st.st_dev,
        ino=st.st_ino,
        mode=stat.S_IMODE(st.st_mode),
    )


def test_review_packages_document_resolver_with_active_validation_snapshot(tmp_path: Path) -> None:
    target_root = tmp_path / "target"
    run_root = tmp_path / "run"
    target_root.mkdir()
    run_root.mkdir()
    src_path = target_root / "src" / "server.py"
    src_path.parent.mkdir()
    content = b'@app.get("/health")\ndef health():\n    return {"ok": True}\n'
    src_path.write_bytes(content)
    src_sha = hashlib.sha256(content).hexdigest()

    snap = ValidationSnapshot(
        run_id="2026-12-13-0002",
        run_root=run_root,
        target_root=target_root,
        target_snapshot="a" * 64,
        resolved_config_sha256="b" * 64,
        swift_enabled=False,
        gather_job_id="job_review_data_indexing",
        snapshot_sha256="c" * 64,
        files={},
        target_files={"src/server.py": _file_record("src/server.py", "target", src_path, src_sha)},
        shards={},
        manifests={},
        handoffs={},
    )
    src_row = Row(
        index="source",
        shard_id="default",
        shard_sha256="a" * 64,
        identity="src:server:1",
        kind="source_file",
        native_id="src/server.py",
        name="server.py",
        payload={"language": "python"},
        location={"path": "src/server.py", "file_sha256": src_sha, "line": 1, "end_line": 3},
    )
    doc_row = SimpleNamespace(identity="doc:route:health")

    def fake_select(name: str, **_kwargs):
        return ["shard0"] if name == "source" else []

    def fake_entities(shards, kinds=()):
        if shards and "source_file" in kinds:
            return [src_row]
        return []

    fake_view = SimpleNamespace(select=fake_select, entities=fake_entities)
    fake_core = SimpleNamespace(
        target_root=target_root.resolve(),
        _validation_snapshot=snap,
    )
    resolve_subject = _build_document_subject_resolver(fake_core, fake_view, {})
    comp_id, matched_rows, gap = resolve_subject(doc_row, {"subject_type": "route", "key": "GET /health"})
    assert gap is None
    assert comp_id == "component:0001"
    assert [r.identity for r in matched_rows] == ["src:server:1"]


def test_openvex_bounded_reader_validation_snapshot_raises_export_error(tmp_path: Path) -> None:
    run_root = tmp_path / "run-ovx"
    target_root = tmp_path / "target"
    (run_root / "data").mkdir(parents=True)
    target_root.mkdir()
    good = b'{"ok": true}\n'
    good_sha = hashlib.sha256(good).hexdigest()
    item_path = run_root / "data" / "input.json"
    item_path.write_bytes(good)

    snap = ValidationSnapshot(
        run_id=run_root.name,
        run_root=run_root,
        target_root=target_root,
        target_snapshot="a" * 64,
        resolved_config_sha256="b" * 64,
        swift_enabled=False,
        gather_job_id="job_review_data_indexing",
        snapshot_sha256="c" * 64,
        files={"data/input.json": _file_record("data/input.json", "run", item_path, good_sha)},
        target_files={},
        shards={},
        manifests={},
        handoffs={},
    )
    settings = OpenVexExportSettings(enabled=True, timeout_seconds=60)
    with validation_scope(run_root, snapshot=snap):
        reader = ovx_inputs.BoundedInputReader(run_root, settings)
        assert reader.json(ovx_contracts.ArtifactRef("data/input.json", good_sha)) == {"ok": True}

        with pytest.raises(ovx_contracts.ExportError) as exc_tamper:
            ovx_inputs.BoundedInputReader(run_root, settings).verify(
                ovx_contracts.ArtifactRef("data/input.json", "f" * 64)
            )
        assert exc_tamper.value.reason == ovx_contracts.ExportFailureReason.INPUT_TAMPERED

        item_path.unlink()
        with pytest.raises(ovx_contracts.ExportError) as exc_missing:
            ovx_inputs.BoundedInputReader(run_root, settings).verify(
                ovx_contracts.ArtifactRef("data/input.json", good_sha)
            )
        assert exc_missing.value.reason == ovx_contracts.ExportFailureReason.INPUT_MISSING


def test_review_behavior_module_resolves_path_annotation() -> None:
    assert review_behavior.Path is Path
    hints = typing.get_type_hints(review_behavior) if hasattr(review_behavior, "__annotations__") else {}
    assert isinstance(hints, dict)


def test_reexecute_retained_handoff_pins_and_binding_accept_immutable_attempts(tmp_path: Path) -> None:
    reexec = _load_reexecute_module()
    storage_dir = tmp_path / "dagster_storage"
    run_id = "2026-12-13-0002"
    parent_uuid = "50a5c676-3aaa-4e4b-be31-7d4d2cc0c958"
    run_root = tmp_path / "runs" / run_id
    config_dir = run_root / "data" / "configuration"
    config_dir.mkdir(parents=True)

    resolved_bytes = canonical_json({"profile": "copilot-prod-opus-5.5"})
    resolved_sha = hashlib.sha256(resolved_bytes).hexdigest()
    (config_dir / "resolved.json").write_bytes(resolved_bytes)
    source_toml = b'[runtime]\nruns_dir = "runs"\n'
    source_sha = hashlib.sha256(source_toml).hexdigest()
    (config_dir / "appsec-review.toml").write_bytes(source_toml)
    atomic_json(
        config_dir / "manifest.json",
        {
            "schema": "appsec-review/run-configuration/3",
            "resolved_sha256": resolved_sha,
            "source_sha256": source_sha,
            "source_layers": [],
        },
    )

    attempt_dir = run_root / "jobs" / "job_review_data_indexing" / "default" / "attempt_0001"
    (attempt_dir / "out").mkdir(parents=True)
    atomic_json(
        attempt_dir / "status.json",
        {
            "schema": "appsec-review/instance-status/1",
            "run_id": run_id,
            "job_id": "job_review_data_indexing",
            "instance_id": "default",
            "attempt_id": "attempt_0001",
            "terminal_status": "COMPLETED_WITH_GAPS",
            "resolved_config_sha256": resolved_sha,
            "source_fingerprint": "b" * 64,
        },
    )
    atomic_json(
        attempt_dir / "claim.json",
        {
            "run_id": run_id,
            "job_id": "job_review_data_indexing",
            "attempt_id": "attempt_0001",
            "resolved_config_sha256": resolved_sha,
            "implementation": {"release": {"sha256": "c" * 64}},
        },
    )
    os.symlink("attempt_0001", attempt_dir.parent / "current")

    step_out = storage_dir / parent_uuid / "review_data_indexing__finalize" / "result"
    step_out.parent.mkdir(parents=True)
    payload = pickle.dumps(
        {
            "run_id": run_id,
            "completed_attempts": {"job_review_data_indexing": "attempt_0001"},
            "completion_status": "COMPLETED_WITH_GAPS",
        }
    )
    step_out.write_bytes(payload)

    fake_instance = SimpleNamespace(storage_directory=lambda: str(storage_dir))
    outputs = [
        {
            "run_id": parent_uuid,
            "step_key": "review_data_indexing__finalize",
            "output_name": "result",
            "sha256": file_sha256(step_out),
            "size_bytes": len(payload),
        }
    ]
    pins = reexec.retained_handoff_pins(fake_instance, outputs, run_root)
    assert pins == {"job_review_data_indexing": "attempt_0001"}

    binding = reexec.current_run_binding(run_root, pins)
    assert binding["base_resolved_config_sha256"] == resolved_sha
    assert binding["retained_release_sha256s"] == ["c" * 64]
    assert binding["target_fingerprint"] == "b" * 64

    (attempt_dir.parent / "current").unlink()
    with pytest.raises(ValueError, match="no sealed current publication"):
        reexec.retained_handoff_pins(fake_instance, outputs, run_root)


def test_code_server_worker_status_uses_proxy_can_cancel_fallback() -> None:
    from dagster._grpc.types import CanCancelExecutionResult
    from dagster._serdes import serialize_value

    class ProxyClient:
        def __init__(self, can_cancel: bool) -> None:
            self._can_cancel = can_cancel

        def get_current_runs(self) -> str:
            raise RuntimeError("UNIMPLEMENTED: code-server proxy")

        def can_cancel_execution(self, request) -> str:
            assert request.run_id == "run-123"
            return serialize_value(CanCancelExecutionResult(can_cancel=self._can_cancel))

    run = SimpleNamespace(
        run_id="run-123",
        tags={CODE_SERVER_INFO_TAG: json.dumps({"host": "code-location", "port": 4000})},
    )
    assert code_server_worker_status(run, client_factory=lambda: ProxyClient(False)) == "NOT_FOUND"
    assert code_server_worker_status(run, client_factory=lambda: ProxyClient(True)) == "RUNNING"



def test_reexecute_run_all_appsec_review_imports_resolve() -> None:
    import ast
    src = (Path(__file__).resolve().parents[2] / "deploy" / "dagster" / "bin" / "reexecute_run.py").read_text(encoding="utf-8")
    tree = ast.parse(src)
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module and node.module.startswith("appsec_review"):
            mod = __import__(node.module, fromlist=[alias.name for alias in node.names])
            for alias in node.names:
                assert hasattr(mod, alias.name), f"missing {node.module}.{alias.name} at line {node.lineno}"



def test_scoped_source_repair_with_real_app_config(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from appsec_review.config import load_config
    from appsec_review.orchestration.topology import enabled_wave1_dependencies
    from appsec_review.runtime import job_is_enabled
    from appsec_review.runtime.registry import builtin_registry
    from appsec_review.runtime.repair import transitive_descendants

    repo_root = Path(__file__).resolve().parents[2]
    cfg = load_config(repo_root / "appsec-review.toml")
    reg = builtin_registry()
    all_ids = set(reg.job_ids())
    deps = enabled_wave1_dependencies({j for j in all_ids if job_is_enabled(cfg, j)}, all_ids)
    assert deps is not None

    target_dir = tmp_path / "target"
    target_dir.mkdir()
    (target_dir / "main.cpp").write_text("int main() { return 0; }\n", encoding="utf-8")
    monkeypatch.setattr("appsec_review.runtime.launch.configured_target", lambda *_a, **_k: target_dir)

    run_root = tmp_path / "2026-12-13-0002"
    desc = set(transitive_descendants("job_review_package_assembly", deps))
    retained_handoffs: dict[str, str] = {}
    for job_id in deps:
        if job_id in desc:
            continue
        attempt = run_root / "jobs" / job_id / "default" / "attempt_0001"
        attempt.mkdir(parents=True)
        (attempt / "status.json").write_text(json.dumps({"schema": "appsec-review/instance-status/1", "terminal_status": "SUCCEEDED"}), encoding="utf-8")
        (run_root / "jobs" / job_id / "default" / "current").symlink_to("attempt_0001")
        retained_handoffs[job_id] = "attempt_0001"

    all_steps = {f"{j.removeprefix('job_')}__begin" for j in deps}
    selected = sorted(f"{j.removeprefix('job_')}__begin" for j in desc)
    binding = {
        "base_resolved_config_sha256": cfg.resolved_sha256,
        "retained_config_sha256s": [cfg.resolved_sha256],
        "retained_release_sha256s": ["1" * 64],
        "target_fingerprint": "none",
    }
    repair, active_deps, resolved_target = _load_reexecute_module().scoped_source_repair(
        cfg,
        run_root,
        ["job_review_package_assembly"],
        selected,
        all_steps,
        {"sha256": "2" * 64},
        binding,
        retained_handoffs,
    )
    assert resolved_target == target_dir
    assert len(active_deps) == 47
    assert repair is not None
    assert len(repair["decisions"]) == 12
    assert repair["decisions"][0] == {"job_id": "job_review_package_assembly", "decision": "REEXECUTE"}
