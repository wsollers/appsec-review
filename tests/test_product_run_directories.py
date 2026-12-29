"""Unit tests for APPSEC_REVIEW_PRODUCT and runs/<product>/<run-id> directory routing."""
from __future__ import annotations

from dataclasses import replace
from types import SimpleNamespace
import json
from pathlib import Path
import sys

import pytest
import yaml

from appsec_review.config import (
    PRODUCT_ENVIRONMENT,
    PRODUCT_SLUG_RE,
    RESERVED_PRODUCT_SLUGS,
    load_config,
    resolve_product_slug,
)
from appsec_review.config.operational import MaterialConfigurationChange, operational_changes
from appsec_review.config.run_selection import RunConfigurations
from appsec_review.jobs.cataloging import source_fingerprint
from appsec_review.jobs.job_review_intake import build_job as build_intake
from appsec_review.observability import monitor
from appsec_review.runtime import GraphRunner
from appsec_review.runtime.configuration import configuration_snapshot, persist_configuration_revision

ROOT = Path(__file__).resolve().parents[1]
DEPLOYMENT = ROOT / "deploy" / "dagster"
if str(DEPLOYMENT / "bin") not in sys.path:
    sys.path.insert(0, str(DEPLOYMENT / "bin"))
import ops  # noqa: E402


def test_resolve_product_slug_accepts_valid_and_rejects_invalid_or_reserved() -> None:
    assert resolve_product_slug(None) is None
    assert resolve_product_slug("") is None
    assert resolve_product_slug("   ") is None
    assert resolve_product_slug("sample-product") == "sample-product"
    assert resolve_product_slug("  engine_client.v2  ") == "engine_client.v2"
    assert resolve_product_slug("a" * 63) == "a" * 63
    assert RESERVED_PRODUCT_SLUGS == frozenset({"metadata", "run-readiness"})
    assert PRODUCT_SLUG_RE.fullmatch("sample-product") is not None

    for bad in (
        "metadata",
        "run-readiness",
        "Sample-Product",
        "-leading",
        ".leading",
        "_leading",
        "../escape",
        "nested/slug",
        "has space",
        "a" * 64,
    ):
        with pytest.raises(ValueError):
            resolve_product_slug(bad)
    with pytest.raises(ValueError):
        resolve_product_slug(123)  # type: ignore[arg-type]


def test_load_config_without_product_is_byte_identical_and_empty_arg_disables_env(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv(PRODUCT_ENVIRONMENT, raising=False)
    base = load_config(ROOT / "appsec-review.toml")
    assert base.product is None
    assert base.runtime.runs_dir == (ROOT / "runs").resolve()
    assert base.runtime.metadata_dir == (ROOT / "runs" / "metadata").resolve()
    base_doc = json.loads(base.resolved_json)
    assert "product" not in base_doc
    assert base_doc["runtime"]["runs_dir"] == "runs"
    assert base_doc["runtime"]["metadata_dir"] == "runs/metadata"

    monkeypatch.setenv(PRODUCT_ENVIRONMENT, "sample-product")
    explicit_disabled = load_config(ROOT / "appsec-review.toml", product="")
    assert explicit_disabled.product is None
    assert explicit_disabled.resolved_json == base.resolved_json
    assert explicit_disabled.resolved_sha256 == base.resolved_sha256
    assert explicit_disabled.layers == base.layers


def test_load_config_with_product_routes_runs_dir_and_keeps_shared_metadata(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(PRODUCT_ENVIRONMENT, "sample-product")
    from_env = load_config(ROOT / "appsec-review.toml")
    explicit = load_config(ROOT / "appsec-review.toml", product="sample-product")
    assert from_env.product == "sample-product"
    assert from_env.resolved_sha256 == explicit.resolved_sha256
    assert from_env.runtime.runs_dir == (ROOT / "runs" / "sample-product").resolve()
    assert from_env.runtime.metadata_dir == (ROOT / "runs" / "metadata").resolve()
    doc = json.loads(from_env.resolved_json)
    assert doc["product"] == "sample-product"
    assert doc["runtime"]["runs_dir"] == "runs/sample-product"
    assert doc["runtime"]["metadata_dir"] == "runs/metadata"

    repo_copy = tmp_path / "repo"
    repo_copy.mkdir()
    (repo_copy / "data").mkdir()
    (repo_copy / "data" / "reference").symlink_to(ROOT / "data" / "reference")
    base_text = (ROOT / "appsec-review.toml").read_text(encoding="utf-8")

    custom_parent_meta = repo_copy / "custom-parent.toml"
    custom_parent_meta.write_text(
        base_text.replace('runs_dir = "runs"', 'runs_dir = "custom_runs"', 1).replace(
            'metadata_dir = "runs/metadata"', 'metadata_dir = "custom_runs/metadata"', 1
        ),
        encoding="utf-8",
    )
    cfg_custom = load_config(custom_parent_meta, product="sample-product")
    assert cfg_custom.runtime.runs_dir == (repo_copy / "custom_runs" / "sample-product").resolve()
    assert cfg_custom.runtime.metadata_dir == (repo_copy / "custom_runs" / "metadata").resolve()
    assert json.loads(cfg_custom.resolved_json)["runtime"]["runs_dir"] == "custom_runs/sample-product"

    custom_already_suffixed = repo_copy / "custom-suffixed.toml"
    custom_already_suffixed.write_text(
        base_text.replace('runs_dir = "runs"', 'runs_dir = "custom_runs/sample-product"', 1).replace(
            'metadata_dir = "runs/metadata"', 'metadata_dir = "custom_runs/sample-product/metadata"', 1
        ),
        encoding="utf-8",
    )
    cfg_suffixed = load_config(custom_already_suffixed, product="sample-product")
    assert cfg_suffixed.runtime.runs_dir == (repo_copy / "custom_runs" / "sample-product").resolve()
    assert cfg_suffixed.runtime.metadata_dir == (repo_copy / "custom_runs" / "sample-product" / "metadata").resolve()

    bad_meta = repo_copy / "bad-meta.toml"
    bad_meta.write_text(
        base_text.replace('runs_dir = "runs"', 'runs_dir = "custom_runs"', 1).replace(
            'metadata_dir = "runs/metadata"', 'metadata_dir = "other/metadata"', 1
        ),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="runtime.metadata_dir"):
        load_config(bad_meta, product="sample-product")


def test_runner_snapshot_revision_and_run_selection_preserve_product(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo_copy = tmp_path / "repo"
    repo_copy.mkdir()
    cfg_path = repo_copy / "appsec-review.toml"
    cfg_path.write_text((ROOT / "appsec-review.toml").read_text(encoding="utf-8"), encoding="utf-8")
    (repo_copy / "data").mkdir()
    (repo_copy / "data" / "reference").symlink_to(ROOT / "data" / "reference")
    (repo_copy / "profiles").symlink_to(ROOT / "profiles")

    cfg = load_config(cfg_path, product="sample-product")
    target = tmp_path / "target"
    target.mkdir()
    (target / "main.cpp").write_text("int main() { return 0; }\n", encoding="utf-8")

    intake = replace(build_intake(), input_identity=lambda _t: "v1", external_input_identity=None)
    result = GraphRunner(cfg, [intake]).run(target_root=target, source_fingerprint=source_fingerprint(target))
    run_id = result["run_id"]
    run_root = repo_copy / "runs" / "sample-product" / run_id
    assert run_root.is_dir()
    assert not (repo_copy / "runs" / run_id).exists()

    manifest = json.loads((run_root / "data" / "configuration" / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["selection"]["product"] == "sample-product"

    monkeypatch.setenv(PRODUCT_ENVIRONMENT, "different-product")
    snap = configuration_snapshot(run_root)
    reloaded = load_config(_snapshot=snap)
    assert reloaded.product == "sample-product"
    assert reloaded.runtime.runs_dir == cfg.runtime.runs_dir
    assert reloaded.resolved_sha256 == cfg.resolved_sha256

    raw_toml = cfg_path.read_text(encoding="utf-8")
    tuned_toml = (
        raw_toml.replace(
            "operation_progress_interval_seconds = 60.0",
            "operation_progress_interval_seconds = 30.0",
        )
        if "operation_progress_interval_seconds = 60.0" in raw_toml
        else raw_toml.replace("[runtime]\n", "[runtime]\noperation_progress_interval_seconds = 30.0\n", 1)
    )
    cfg_path.write_text(tuned_toml, encoding="utf-8")
    cfg_rev = load_config(cfg_path, product="sample-product")
    rev_snap = persist_configuration_revision(cfg_rev, run_root)
    assert rev_snap.manifest["selection"]["product"] == "sample-product"

    cfg_other_prod = load_config(cfg_path, product="another-product")
    with pytest.raises(MaterialConfigurationChange):
        operational_changes(json.loads(cfg_rev.resolved_json), json.loads(cfg_other_prod.resolved_json))

    rc_with_prod = RunConfigurations(cfg)
    tagged_prod = rc_with_prod.for_tags({"appsec/no_build": "true"})
    assert tagged_prod.product == "sample-product"
    assert tagged_prod.runtime.runs_dir == (repo_copy / "runs" / "sample-product").resolve()

    cfg_no_prod = load_config(cfg_path, product="")
    rc_no_prod = RunConfigurations(cfg_no_prod)
    tagged_no_prod = rc_no_prod.for_tags({"appsec/no_build": "true"})
    assert tagged_no_prod.product is None
    assert tagged_no_prod.runtime.runs_dir == (repo_copy / "runs").resolve()


def test_compose_env_example_and_ops_run_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    compose = yaml.safe_load((DEPLOYMENT / "compose.yaml").read_text(encoding="utf-8"))
    for service in ("code-location", "webserver", "daemon"):
        assert (
            compose["services"][service]["environment"]["APPSEC_REVIEW_PRODUCT"]
            == "${APPSEC_REVIEW_PRODUCT:-}"
        )
    env_example = (DEPLOYMENT / ".env.example").read_text(encoding="utf-8")
    assert "# APPSEC_REVIEW_PRODUCT=" in env_example
    assert ops.PRODUCT_VARIABLE == "APPSEC_REVIEW_PRODUCT"
    assert ops.PRODUCT_VARIABLE in ops.DEPLOY_VARIABLES

    fake_root = tmp_path / "checkout"
    (fake_root / "deploy" / "dagster").mkdir(parents=True)
    monkeypatch.setattr(ops, "ROOT", fake_root)
    monkeypatch.delenv(ops.PRODUCT_VARIABLE, raising=False)

    run_id = "2026-12-24-0001"
    assert ops.run_directory(run_id, {}) == fake_root / "runs" / run_id
    assert (
        ops.run_directory(run_id, {ops.PRODUCT_VARIABLE: "sample-product"})
        == fake_root / "runs" / "sample-product" / run_id
    )

    env_file = fake_root / "deploy" / "dagster" / ".env"
    env_file.write_text("APPSEC_REVIEW_PRODUCT=sample-product\n", encoding="utf-8")
    assert ops.run_directory(run_id, {}) == fake_root / "runs" / "sample-product" / run_id
    assert ops.run_directory(run_id, {ops.PRODUCT_VARIABLE: ""}) == fake_root / "runs" / run_id
    env_file.unlink()

    (fake_root / "runs" / "metadata" / run_id).mkdir(parents=True)
    (fake_root / "runs" / "run-readiness" / run_id).mkdir(parents=True)
    assert ops.run_directory(run_id, {}) == fake_root / "runs" / run_id

    prod_run = fake_root / "runs" / "sample-product" / run_id
    (prod_run / "data" / "configuration").mkdir(parents=True)
    (prod_run / "data" / "configuration" / "manifest.json").write_text(
        json.dumps(
            {
                "selection": {
                    "profile": "prod",
                    "overlay": None,
                    "product": "sample-product",
                    "compiler_target": "msvc",
                    "no_build": True,
                }
            }
        ),
        encoding="utf-8",
    )
    assert ops.run_directory(run_id, {}) == prod_run
    assert ops.recorded_selection(run_id) == ("prod", "")
    assert ops.run_compiler_target(SimpleNamespace(run_id=run_id, compiler_target=None)) == "msvc"
    assert ops.run_no_build(SimpleNamespace(run_id=run_id, no_build=False), "dev") is True

    (fake_root / "runs" / "second-product" / run_id).mkdir(parents=True)
    with pytest.raises(ops.OpsError, match="ambiguous"):
        ops.run_directory(run_id, {})
    assert (
        ops.run_directory(run_id, {ops.PRODUCT_VARIABLE: "second-product"})
        == fake_root / "runs" / "second-product" / run_id
    )


def test_monitor_resolves_product_runs_root(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    repo_copy = tmp_path / "repo"
    repo_copy.mkdir()
    cfg_path = repo_copy / "appsec-review.toml"
    cfg_path.write_text((ROOT / "appsec-review.toml").read_text(encoding="utf-8"), encoding="utf-8")
    (repo_copy / "data").mkdir()
    (repo_copy / "data" / "reference").symlink_to(ROOT / "data" / "reference")

    cfg = load_config(cfg_path, product="sample-product")
    target = tmp_path / "target"
    target.mkdir()
    (target / "main.cpp").write_text("int main() { return 0; }\n", encoding="utf-8")
    intake = replace(build_intake(), input_identity=lambda _t: "v1", external_input_identity=None)
    result = GraphRunner(cfg, [intake]).run(target_root=target, source_fingerprint=source_fingerprint(target))
    run_id = result["run_id"]

    monkeypatch.delenv(PRODUCT_ENVIRONMENT, raising=False)
    rc = monitor.main(["--run-id", run_id, "--runs-root", str(repo_copy / "runs" / "sample-product"), "--json"])
    assert rc in (0, 2)
    payload = json.loads(capsys.readouterr().out)
    assert payload["run_id"] == run_id

    monkeypatch.chdir(repo_copy)
    monkeypatch.setenv(PRODUCT_ENVIRONMENT, "sample-product")
    rc = monitor.main(["--run-id", run_id, "--json"])
    assert rc in (0, 2)
    payload = json.loads(capsys.readouterr().out)
    assert payload["run_id"] == run_id

    monkeypatch.delenv(PRODUCT_ENVIRONMENT, raising=False)
    rc = monitor.main(["--run-id", run_id, "--json"])
    assert rc in (0, 2)
    payload = json.loads(capsys.readouterr().out)
    assert payload["run_id"] == run_id

    (repo_copy / "runs" / "other-product" / run_id).mkdir(parents=True)
    with pytest.raises(ValueError, match="ambiguous"):
        monitor.resolve_runs_root(repo_copy / "runs", run_id, {})
