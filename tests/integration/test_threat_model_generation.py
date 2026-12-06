"""Manual integration of job_threat_model_generation behind real producers (T-107)."""
from __future__ import annotations

import json
from pathlib import Path
import shutil
from typing import Any

from appsec_review.indexing.store import accepted_handoff
from appsec_review.jobs.cataloging import source_fingerprint
from appsec_review.jobs.job_review_intake import build_job as build_intake
from appsec_review.jobs.job_target_catalog import build_job as build_catalog
from appsec_review.jobs.job_threat_model_generation import build_job
from appsec_review.jobs.job_threat_model_generation.job import PUBLISH
from appsec_review.runtime import JobRunner
from appsec_review.storage.shared import verify_reference
from appsec_review.threat_model.codec import evidence_ref_from_plain
from appsec_review.threat_model.contract import AUTHORITY, JOB_ID, Limits
from appsec_review.threat_model.index_view import DECLARED_INPUTS, IndexEvidenceView
from appsec_review.threat_model.render import render_markdown, render_mermaid
from appsec_review.threat_model.validate import validate_documents
from tests.integration._subgraph import SubgraphRunner
from tests.release_support import write_release
from tests.test_threat_model_generation_job import FIXTURE, ROOT, _config as _base_config

CATALOG, INTAKE = "job_target_catalog", "job_review_intake"


def _config(tmp_path: Path, **kwargs: Any) -> Any:
    cfg = _base_config(tmp_path, **kwargs)
    owasp_dst = tmp_path / "data" / "reference" / "owasp"
    if not owasp_dst.exists():
        shutil.copytree(ROOT / "data" / "reference" / "owasp", owasp_dst)
    return cfg


def _graph(config: Any) -> SubgraphRunner:
    return SubgraphRunner(config, [build_intake(), build_catalog(), build_job()])


def _target(tmp_path: Path) -> Path:
    target = tmp_path / "target"
    shutil.copytree(FIXTURE, target)
    return target


def _published(run_root: Path) -> tuple[dict[str, Any], dict[str, Any]]:
    accepted = accepted_handoff(run_root, JOB_ID)
    assert accepted is not None, "the threat-model job published no completed attempt"
    handoff = dict(accepted.handoff)
    result = json.loads(verify_reference(run_root, handoff["outputs"][PUBLISH]["artifact"]).read_bytes())
    documents: dict[str, Any] = {"result.json": result}
    for name, identity in result["artifacts"].items():
        data = verify_reference(run_root, identity).read_bytes()
        documents[name] = json.loads(data) if name.endswith(".json") else data.decode("utf-8")
    return handoff, documents


def test_catalog_through_threat_model_on_the_client_server_fixture(tmp_path: Path) -> None:
    config = _config(tmp_path, profile="dev")
    target = _target(tmp_path)
    outcome = _graph(config).run(target_root=target, source_fingerprint=source_fingerprint(target))
    assert outcome["status"] == "COMPLETED_WITH_GAPS", outcome
    run_root = config.runtime.runs_dir / outcome["run_id"]
    handoff, documents = _published(run_root)
    dfd, model, evidence, result = (
        documents[name] for name in ("dfd.json", "threat-model.json", "evidence.json", "result.json")
    )
    validate_documents(dfd, model, evidence, result)
    assert (dfd["origin"]["authority"], dfd["origin"]["target_supplied"], dfd["origin"]["model"]) == (
        AUTHORITY,
        False,
        None,
    )
    assert dfd["origin"]["target_snapshot"] == source_fingerprint(target)

    processes = {item["name"] for item in dfd["elements"] if item["kind"] == "process"}
    assert {"echo-client", "echo-server"} <= processes
    assert all(item["basis"] == "declared" for item in dfd["elements"] if item["kind"] == "process")
    ledger = {(row["producer"], row["output_kind"]): row for row in result["input_ledger"]}
    assert set(DECLARED_INPUTS) <= set(ledger)
    assert ledger[(CATALOG, "build_units")]["state"] in {"read", "partial"}
    assert ledger[("job_tree_sitter_ast", "tree_sitter_ast")]["state"] in {"absent", "disabled"}
    assert ledger[("job_deployment_inventory", "deployment_inventory")]["state"] == "not_registered"

    view = IndexEvidenceView(run_root)
    references = [evidence_ref_from_plain(item) for item in evidence["references"]]
    assert references and all(view.resolves(item) for item in references)

    fresh = {f"views/{name}": text for name, text in render_mermaid(dfd, Limits())[0].items()}
    fresh["views/threat-model.md"] = render_markdown(dfd, model, result)
    assert fresh.items() <= {name: text for name, text in documents.items() if name.startswith("views/")}.items()
    assert not (run_root / "data" / "indices").exists()


def test_repaired_upstream_reruns_only_the_threat_model_job(tmp_path: Path) -> None:
    config = _config(tmp_path, profile="dev")
    write_release(tmp_path, (INTAKE, CATALOG, JOB_ID))
    target = _target(tmp_path)
    fingerprint = source_fingerprint(target)
    first = _graph(config).run(target_root=target, source_fingerprint=fingerprint)
    assert first["status"] == "COMPLETED_WITH_GAPS", first
    run_root = config.runtime.runs_dir / first["run_id"]
    before, _ = _published(run_root)

    unchanged = _graph(config).run(target_root=target, source_fingerprint=fingerprint, run_id=first["run_id"])
    decisions = {item["job_id"]: item for item in unchanged["decisions"]}
    assert decisions[INTAKE]["action"] == "REUSE"
    assert decisions[CATALOG]["action"] == "REUSE"
    before, _ = _published(run_root)

    repaired = JobRunner(config).run(
        build_catalog(),
        run_id=first["run_id"],
        target_root=target,
        source_fingerprint=fingerprint,
    )
    assert repaired["attempt_id"] != "attempt_0001"

    resumed = _graph(config).run(target_root=target, source_fingerprint=fingerprint, run_id=first["run_id"])
    decisions = {item["job_id"]: item for item in resumed["decisions"]}
    assert {job_id: item["action"] for job_id, item in decisions.items()} == {
        INTAKE: "REUSE",
        CATALOG: "REUSE",
        JOB_ID: "RUN",
    }
    assert f"upstream {CATALOG} current attempt changed" in decisions[JOB_ID]["reasons"]
    after, documents = _published(run_root)
    assert after["attempt_id"] != before["attempt_id"]
    validate_documents(*(documents[name] for name in ("dfd.json", "threat-model.json", "evidence.json", "result.json")))
