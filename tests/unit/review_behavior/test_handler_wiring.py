"""Real lane-assembly handlers, with only their separately tested step boundaries replaced."""
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from appsec_review.config.inference_review import parse_inference_review_settings
from appsec_review.jobs.job_inference_security_review import job
from appsec_review.review import hunt_plan
from appsec_review.review.lead_families import LeadCollection
from appsec_review.review.packages import Assembly
from tests.config_support import toml_document

ROOT = Path(__file__).resolve().parents[3]


@pytest.mark.parametrize("lane", ["lead", "hunt"])
def test_real_assembly_handler_supplies_original_core_and_preserves_cutoff_sources(tmp_path, monkeypatch, lane):
    settings = parse_inference_review_settings(
        toml_document(ROOT / "appsec-review.toml")["jobs"]["job_inference_security_review"]["settings"]
    )
    root = tmp_path / "run"
    unit_root = root / "data" / "unit"
    unit_root.mkdir(parents=True)
    scope, core = object(), SimpleNamespace(close=lambda: observed.__setitem__("core", "closed"))
    collection = LeadCollection((), (), {}, None)
    observed, events = {}, []
    reference = SimpleNamespace(accepted_ids=(), gap=None, record=lambda: {})
    reference.with_fallback = lambda values: reference
    manifest = {"units": [{"unit_key": "unit", "position": 1, "hunted": False,
                           "source_ids": ["source"], "coverage_scope": "operation"}],
                "admission": [], "content_sha256": "a" * 64}

    def assemble(actual_scope, package_settings, **kwargs):
        assert actual_scope is scope and kwargs["collection"] is collection
        assert kwargs["behavior_core"] is core
        assert package_settings.max_operation_records == "all"
        observed["assembly"] = kwargs
        return Assembly((), manifest, ())

    def publish(assembly, directory, *, run_root):
        assert run_root == root and assembly.manifest == manifest
        directory.mkdir(parents=True)
        path = directory / "package-manifest.json"
        path.write_text(json.dumps(manifest))
        observed["publication"] = path
        return path

    def collect(actual_scope, assessments=None, *, filters=None, first_check=None, exceptions=None):
        assert actual_scope is scope and assessments is None and not first_check and exceptions is None
        assert filters == settings.lead_filters
        observed["collect"] = filters
        return collection

    monkeypatch.setattr(job, "_scope", lambda _: scope)
    monkeypatch.setattr(job, "_settings", lambda _: settings)
    monkeypatch.setattr(job, "load_cwe_reference", lambda _: reference)
    monkeypatch.setattr(job, "resolve_context_manifest", lambda _: (root / "manifest.json", "b" * 64))
    monkeypatch.setattr(job, "open_worker_core", lambda *a, **k: core)
    monkeypatch.setattr(job, "AcceptedSliceSources", lambda scope, *, core: "source-boundary")
    monkeypatch.setattr(job, "assemble_packages", assemble)
    monkeypatch.setattr(job, "publish_packages", publish)
    monkeypatch.setattr(job, "collect_leads", collect)
    # The handler reads two upstream artifacts: the triage document and the hunting campaign plan (T-5030).
    def read(_root, ref):
        if ref.get("name") == "packages.plan_hunt_campaign":
            return hunt_plan.disabled_document(settings.hunting)
        if str(ref.get("path", "")).endswith("package-manifest.json"):
            return manifest
        return {"enabled": False}

    monkeypatch.setattr(job, "_read", read)
    monkeypatch.setattr(job, "_excluded", lambda _: set())
    monkeypatch.setattr(job, "_membership", lambda *a: {})
    monkeypatch.setattr(job, "_taxonomy", lambda _: (None, None))
    monkeypatch.setattr(job, "crosswalk_tags", lambda _: ())
    unit_id = f"packages.assemble_{lane}_packages"
    def output_dir(artifact):
        out = root / "out" / artifact.name
        out.mkdir(parents=True, exist_ok=True)
        return out

    unit = SimpleNamespace(
        unit_id=unit_id, unit_root=unit_root,
        job=SimpleNamespace(run_root=root, run_id="run", attempt_root=root / "attempt", output_dir=output_dir, events=SimpleNamespace(
            write=lambda name, **details: events.append((name, details)))),
        output=lambda name: {"artifact": {"name": name, "sha256": "c" * 64}, "manifest_path": "manifest.json",
                             "manifest_sha256": "b" * 64})
    handler = next(item.handler for item in job.build_job(repository_root=ROOT).units if item.unit_id == unit_id)
    result = handler(unit)
    output = json.loads((root / result["artifact"]["path"]).read_bytes())
    # The lane document adds the campaign fields to every unit row (none under a disabled plan).
    assert output["units"] == [{**row, "hunt_area": None, "hunt_gap": None} for row in manifest["units"]]
    # The manifest's only unit isn't hunted, and the hunt lane names it.
    waiting = {"lead": [], "hunt": ["hunt_units_unfinished: 0 failed and 1 waiting of 1: below hunt_max_units (1)"]}[lane]
    assert output["lane"] == lane and result["gaps"] == waiting
    assert result["terminal_status"] == ("COMPLETED_WITH_GAPS" if waiting else "SUCCEEDED")
    assert output["hunt_plan"]["status"] == "disabled" and output["hunt_plan"]["plan_id"] is None
    assert events == [("INFERENCE_REVIEW_PACKAGES_ASSEMBLED", {"lane": lane, "package_count": 0,
                                                              "packages_above_max_bytes": 0})]
    assert result["packages_above_max_bytes"] == 0
    assert set(observed) == {"collect", "assembly", "publication", "core"}
