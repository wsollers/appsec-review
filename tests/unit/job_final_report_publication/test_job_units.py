"""Unit tests for job_final_report_publication handlers, integrity checks, and dataset file custody."""
from __future__ import annotations

from copy import deepcopy
from collections import Counter
import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from appsec_review.config import JobConfig
from appsec_review.container_runtime.executor import CommandOutcome, ContainerExecutor
from appsec_review.indexing.store import AcceptedHandoff
from appsec_review.jobs.bound_artifacts import artifact_ref, read_bound, read_bound_json
from appsec_review.jobs.completion_contracts import DOSSIER_PUBLICATION_SCHEMA
from appsec_review.jobs.engineering_contracts import (
    FINAL_PUBLICATION_GATE_HANDOFF_SCHEMA, FINAL_PUBLICATION_GATE_SCHEMA,
    FINAL_REPORT_HANDOFF_SCHEMA, FINAL_REPORT_SCHEMA,
)
from appsec_review.jobs.job_final_publication_gate import classify as gate_classify
from appsec_review.jobs.job_final_publication_gate.attachments import _dossiers, capability
from appsec_review.jobs.job_final_publication_gate import verify as gate_verify
from appsec_review.jobs.job_final_report_publication import JOB_ID, build_job
from appsec_review.jobs.job_final_report_publication import job as report_job
from appsec_review.jobs.job_final_report_publication import sarif as report_sarif
from appsec_review.jobs.job_final_report_publication.pdf import RECEIPT_SCHEMA, bind_dossiers
from appsec_review.reporting.dossier_render import render_dossier
from appsec_review.reporting.dossiers import build_dossier
from appsec_review.review.identity import sha256_hex
from appsec_review.review.ledger import LedgerWriter, merge_shards, project
from appsec_review.review.models import GapClass, IntegrityError, make_gap
from appsec_review.runtime import JobContext, UnitContext
from appsec_review.runtime.artifacts import iter_instance_gaps, unit_step_dir
from appsec_review.storage import atomic_bytes, atomic_json, canonical_json, file_sha256
from tests.dossier_fixture import settings as dossier_settings
from tests.unit.review_decision_audit_wiring.helpers import events, put, verified_document

ROOT = Path(__file__).resolve().parents[3]
GATE_JOB = "job_final_publication_gate"
ATTEMPT = f"jobs/{JOB_ID}/default/attempt_0001"
IMAGE_TAG = "appsec-review/tool-report-latex:1.0.0"
IMAGE_ID = "sha256:" + "ab" * 32
PDF = b"%PDF-1.5\n" + b"synthetic executive report " * 4 + b"\n%%EOF\n"
EXCERPT = "SECRET_EXCERPT_memcpy(buf, input, length);"


def fake_executor(seen: list, *, render_status: int = 0, pdf: bytes | None = PDF, timed_out: bool = False,
                  image_id: str = IMAGE_ID):
    """A ContainerExecutor whose docker runner writes a PDF into the scratch mount instead of running an image."""

    class FixtureExecutor(ContainerExecutor):
        def _docker_bind_source(self, path):
            return path

    def factory(catalog, root):
        def runner(argv, timeout):
            seen.append(tuple(argv))
            if argv[1:3] == ("image", "inspect"):
                return CommandOutcome(0, image_id.encode(), b"")
            if "run" in argv:
                mounts = [argv[i + 1] for i, value in enumerate(argv) if value == "--mount"]
                spec = next(item for item in mounts if "dst=/scratch" in item)
                scratch = Path(spec.split("src=", 1)[1].split(",dst=")[0])
                if pdf is not None:
                    (scratch / "report.pdf").write_bytes(pdf)
                (scratch / "report.log").write_bytes(b"xelatex log\n")
                (scratch / "report.pdfinfo.txt").write_bytes(b"Pages: 3\n")
            return CommandOutcome(render_status, b"renderer output", b"renderer diagnostic", timed_out=timed_out)
        return FixtureExecutor(catalog, root, runner=runner)
    return factory


def dossier_for(finding: dict[str, Any], run_id: str) -> dict[str, Any]:
    return build_dossier(
        run_id=run_id, kind="confirmed_finding", finding=finding,
        claim={"claim_id": finding["claim_id"], "state": finding["state"],
               "statement": "An attacker-controlled length reaches a fixed-size copy without a bound check.",
               "weakness_cwe": "CWE-120", "security_predicate": "memory_corruption", "preconditions": []},
        relations=[{"relation_id": key, "claim_id": finding["claim_id"], "kind": "supports",
                    "admissibility": "direct", "complete": True}
                   for key in finding["direct_evidence"] + finding["analyst_assessed_evidence"]],
        excerpts=[{"identity": "asr:source_file:" + "f" * 64,
                   "location": {"path": "src/parser.c", "source_id": "s", "file_sha256": "f" * 64,
                                "target_snapshot": "synthetic-snapshot", "mapping_method": "exact",
                                "ambiguous": False},
                   "excerpt_start_line": 40, "excerpt_end_line": 52, "excerpt": EXCERPT}],
        provenance={},
    )


def _setup_run(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    degraded: bool = False,
    profile: dict[str, Any] | None = None,
    render_pdf: bool = True,
    max_pdf_bytes: int = 16777216,
    dossier: bool = False,
    verified: dict[str, Any] | None = None,
    run_id: str = "run-report",
) -> SimpleNamespace:
    root = tmp_path / run_id
    verified = deepcopy(verified) if verified is not None else verified_document()
    verified["run_id"] = root.name
    for name in verified["inputs"]:
        verified["inputs"][name] = put(root, f"data/{name}.json", {"input": name})
    verified["bindings"] = list(verified["inputs"].values())
    dossier_document = None
    if dossier:
        # Exercise the actual writer, publication verifier and gate projection, not a second file-map serializer.
        dossier_document = dossier_for(verified["packages"][0], root.name)
        base = "data/jobs/job_dossier_publication/attempts/attempt_0001/steps/dossiers/tasks/create/d1"
        item = render_dossier(root, root / base, dossier_document,
                              settings=dossier_settings(render_pdf=False), repository_root=ROOT,
                              executor_factory=lambda *_: pytest.fail("dossier PDF disabled"))
        publication = {
            "schema": DOSSIER_PUBLICATION_SCHEMA, "run_id": root.name, "items": [item], "omitted": [],
            "counts": {"admitted": 1, "items": 1, "omitted": 0,
                       "by_kind": {"confirmed_finding": 1, "poc": 0},
                       "by_status": {"rendered": 0, "render_failed": 0, "latex_only": 1}},
            "caps": {"max_dossiers": 1},
        }
        verified["attachments"]["dossiers"] = _dossiers(
            root, publication, {row["finding_package_id"]: row for row in verified["packages"]},
            [], verified["bindings"],
        )
        handoff = put(root, "data/jobs/job_dossier_publication/attempts/attempt_0001/handoff.json", {"job": "dossiers"})
        summary = put(root, "data/jobs/job_dossier_publication/attempts/attempt_0001/summary.json", publication)
        verified["capabilities"]["dossiers"] = capability(True, handoff=handoff, summary=summary, count=1)
        verified["bindings"] += [handoff, summary]
        verified["bindings"] = [{"path": path, "sha256": digest}
                                for path, digest in sorted({(row["path"], row["sha256"])
                                                           for row in verified["bindings"]})]
    if degraded:
        verified["review"]["status"] = "DEGRADED"
        verified["accounting"]["outcome"] = "DEGRADED"

    resolved_payload: dict[str, Any] = {"jobs": {JOB_ID: {"settings": {"render_timeout_seconds": 600}}}}
    if profile is not None:
        resolved_payload["configuration_profile"] = profile
    config_ref = put(root, "data/configuration/resolved.json", resolved_payload)
    put(root, "data/configuration/manifest.json", {"resolved_sha256": config_ref["sha256"]})
    verified["bindings"].append(config_ref)

    classification = gate_classify.classify(verified)
    gate = gate_classify.gate_document(FINAL_PUBLICATION_GATE_SCHEMA, verified, classification)
    gate_path = root / "data/jobs/job_final_publication_gate/attempts/attempt_0001/steps/acceptance/tasks/publish_handoff/final-publication-gate.json"
    atomic_json(gate_path, gate)
    gate_ref = artifact_ref(root, gate_path)

    published = {
        "schema": FINAL_PUBLICATION_GATE_HANDOFF_SCHEMA,
        "artifact": gate_ref,
        "item_count": gate["package_counts"]["total"],
    }
    handoff_payload = {
        "job_id": GATE_JOB,
        "outputs": {"acceptance.publish_handoff": published},
    }
    handoff_ref = put(
        root,
        "data/jobs/job_final_publication_gate/attempts/attempt_0001/handoff.json",
        handoff_payload,
    )
    accepted = AcceptedHandoff(GATE_JOB, handoff_payload, handoff_ref["sha256"], handoff_ref["path"])
    monkeypatch.setattr(
        gate_verify,
        "accepted_handoff",
        lambda _run_root, job_id: accepted if job_id == GATE_JOB else None,
    )

    settings = {"enabled": True, "markdown_evidence_ids": 8, "markdown_gap_ids": 16, "render_pdf": render_pdf,
                "image_tag": IMAGE_TAG, "image_id": IMAGE_ID, "render_timeout_seconds": 600,
                "max_pdf_bytes": max_pdf_bytes}
    config = JobConfig(JOB_ID, "final_report_publication", 1, None, settings, {})
    ev = events()
    (root / ATTEMPT).mkdir(parents=True, exist_ok=True)
    atomic_json(root / ATTEMPT / "claim.json", {"upstream_handoffs": {GATE_JOB: accepted.sha256}})
    job_ctx = JobContext(
        root.name, "attempt_0001", "unit-fixture", ROOT, root, root / ATTEMPT, root / "metadata", {}, config, ev,
        produces=report_job.PRODUCES, consumes=report_job.CONSUMES,
    )

    def unit(unit_id: str, outputs: dict[str, Any] | None = None) -> UnitContext:
        step, task = unit_id.split(".")
        step_p = unit_step_dir(root / ATTEMPT, unit_id)
        step_p.mkdir(parents=True, exist_ok=True)
        return UnitContext(job_ctx, unit_id, step, task, step_p, outputs or {})

    return SimpleNamespace(
        root=root,
        gate=gate,
        gate_path=gate_path,
        gate_ref=gate_ref,
        accepted=accepted,
        job_ctx=job_ctx,
        events=ev,
        unit=unit,
        verified=verified,
        dossier=dossier_document,
    )


def run_units(fx: SimpleNamespace, built: Any) -> dict[str, Any]:
    outputs: dict[str, Any] = {}
    for u in built.units:
        outputs[u.unit_id] = u.handler(fx.unit(u.unit_id, outputs))
    return outputs


def _runtime_outcomes(fx, outputs):
    seen_ids: set[str] = set()
    deduped: list[dict[str, Any]] = []
    for unit_id, result in outputs.items():
        for gap in result.get("gaps", ()):
            rec = fx.job_ctx.record_gap(gap, unit_id=unit_id)
            d = rec.to_dict() if hasattr(rec, "to_dict") else dict(gap)
            gid = d["gap_id"]
            if gid not in seen_ids:
                seen_ids.add(gid)
                deduped.append(d)
    fx.job_ctx.close_gap_streams()
    streamed = list(iter_instance_gaps(fx.root / ATTEMPT))
    assert {g.gap_id for g in streamed} == seen_ids
    return {
        "gaps": deduped,
        "coverage": {"gap_count": len(deduped), "disposition": "partial" if deduped else "complete"},
    }


@pytest.mark.parametrize("distinct_scope", [False, True], ids=["repeated-canonical-gap", "distinct-scoped-gaps"])
@pytest.mark.parametrize("pdf_failed", [False, True], ids=["pdf-disabled", "pdf-failed"])
def test_publication_counts_gate_gaps_once_and_preserves_scoped_ledger_gaps(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, distinct_scope: bool, pdf_failed: bool,
) -> None:
    paths = []
    for index in range(2):
        writer = LedgerWriter(tmp_path / f"ledger-{index}.jsonl", f"review.scope_{index}")
        gap = make_gap(GapClass.WORKER_GAP, f"scope-{index if distinct_scope else 0}", "worker unavailable")
        writer.record_gap(gap)
        writer.seal()
        paths.append(writer.path)
    ledger = project(merge_shards(paths).events)
    verified = verified_document()
    verified["gap_ids"] = [gap.gap_id for gap in ledger.gaps]
    verified["accounting"]["gaps_by_class"] = dict(Counter(gap.gap_class.value for gap in ledger.gaps))
    verified["review"]["status"] = verified["accounting"]["outcome"] = "DEGRADED"
    fx = _setup_run(tmp_path, monkeypatch, render_pdf=pdf_failed, verified=verified)
    factory = (fake_executor([], render_status=1, pdf=None) if pdf_failed else
               lambda *_: pytest.fail("PDF renderer disabled"))
    outputs = run_units(fx, build_job(executor_factory=factory))
    report = read_bound_json(fx.root, outputs["report.assemble"]["artifact"])
    published = outputs["acceptance.publish_handoff"]
    sarif_gaps = read_bound_json(fx.root, published["sarif_result"])["gaps"]
    outcomes = _runtime_outcomes(fx, outputs)
    assert len(report["gap_ids"]) == 1 + distinct_scope
    assert report["gap_ids"] == fx.gate["gap_ids"] == verified["gap_ids"]
    limitations = [row for row in fx.gate["limitations"] if row["kind"] == "gap"]
    assert {row["limitation_id"]: row["count"] for row in limitations} == {
        "review_degraded": 1 + distinct_scope, "gaps_recorded": 1 + distinct_scope}
    assert report["limitations"] == fx.gate["limitations"]
    # Two different summary scopes are not two copies of each ledger gap. Neither counter is summed.
    # Two gate scopes, one PDF gap, one omitted SARIF record and the total of the omitted records.
    assert len(published["gaps"]) == 5
    assert published["gaps"] == [*outputs["report.render_pdf"]["gaps"], *sarif_gaps]
    gate_gaps = [row for row in sarif_gaps if row["scope_id"] is not None]
    assert {row["scope_id"]: row["reason"] for row in gate_gaps} == {
        row["limitation_id"]: row["statement"] for row in limitations}
    assert len({row["gap_id"] for row in sarif_gaps}) == len(sarif_gaps) == 4
    assert published["terminal_status"] == "COMPLETED_WITH_GAPS"
    assert outcomes["coverage"]["gap_count"] == len(outcomes["gaps"]) == 5
    assert {row["gap_id"] for row in outcomes["gaps"]} == {row["gap_id"] for row in published["gaps"]}


def test_every_report_and_sarif_show_the_rating_before_vetting_and_that_it_is_not_final(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    verified = verified_document()
    finding = verified["packages"][0]
    finding["ship_block"] = {**finding["ship_block"], "technical_severity": None}
    scope = {"findings": [{**{key: finding[key] for key in ("finding_package_id", "claim_id")}, "severity": "high",
                           "range": "high", "basis": "model", "place": None}]}
    for module in (report_job, report_sarif):
        monkeypatch.setattr(module, "certified_scope", lambda *_: scope)
    fx = _setup_run(tmp_path, monkeypatch, dossier=True, verified=verified)
    outputs = run_units(fx, build_job(executor_factory=fake_executor([])))
    texts = {path.name: path.read_text(encoding="utf-8").replace(r"\allowbreak{}", "")
             for path in (fx.root / ATTEMPT / "out").rglob("*") if path.suffix in {".md", ".html", ".tex"}}
    assert {"final-report.md", "final-report.html", "final-report.tex"} < set(texts)
    assert [name for name, text in texts.items() if "high (before vetting, not final)" not in text] == []
    for name in ("final-report.md", "final-report.html", "final-report.tex"):
        assert "high, rated by a model; not a final rating" in texts[name]
    published = outputs["acceptance.publish_handoff"]
    result, = read_bound_json(fx.root, published["sarif"])["runs"][0]["results"]
    assert (result["level"], result["properties"]["severity_basis"]) == ("error", "rating_before_vetting")
    # The published record keeps what the review decided.
    report = read_bound_json(fx.root, published["artifact"])
    assert report["findings"][0]["ship_block"]["technical_severity"] is None


@pytest.mark.parametrize("case", ["complete", "gate-gap", "missing-record"])
def test_optional_sarif_enrichment_is_not_a_completion_gap(tmp_path, monkeypatch, case):
    fx = _setup_run(tmp_path, monkeypatch, dossier=case != "missing-record", degraded=case == "gate-gap")
    outputs = run_units(fx, build_job(executor_factory=fake_executor([])))
    assembled, published = outputs["report.assemble"], outputs["acceptance.publish_handoff"]
    accounting = read_bound_json(fx.root, published["sarif_result"])
    sarif = read_bound_json(fx.root, published["sarif"])
    run = sarif["runs"][0]
    outcomes = _runtime_outcomes(fx, outputs)
    expected = "SUCCEEDED" if case == "complete" else "COMPLETED_WITH_GAPS"
    assert assembled["terminal_status"] == published["terminal_status"] == accounting["terminal_status"] == expected
    assert accounting["gaps"] == assembled["gaps"] == published["gaps"]
    assert outcomes["coverage"]["gap_count"] == len(accounting["gaps"]) == {
        "complete": 0, "gate-gap": 1, "missing-record": 2}[case]
    assert outcomes["coverage"]["disposition"] == ("complete" if case == "complete" else "partial")
    if case == "missing-record":
        assert run["results"] == []
        assert [row["reason"].split(":")[0] for row in accounting["gaps"]] == [
            "SARIF leaves out 1 finding because 1 has no source path", "sarif_record_omitted"]
        assert "optional_capability_limitations" not in run["properties"]
    else:
        identity = fx.dossier["finding"]["finding_package_id"]
        assert run["properties"]["optional_capability_limitations"] == [
            {"finding_id": identity, "capability": "codeFlows",
             "reason": f"sarif_codeflow_omitted:{identity}:ordered_trace_not_in_accepted_dossier_contract"},
            {"finding_id": identity, "capability": "fixes",
             "reason": f"sarif_fix_omitted:{identity}:qualified_remediation_not_available"},
        ]
        result, = run["results"]
        assert result["properties"]["finding_id"] == identity
        assert "codeFlows" not in result and "fixes" not in result
        assert accounting["telemetry"]["reporting.sarif_results_total"] == 1
        assert accounting["telemetry"]["reporting.sarif_codeflows_emitted"] == 0
        assert accounting["telemetry"]["reporting.sarif_fixes_emitted"] == 0
        if case == "gate-gap":
            assert accounting["gaps"][0]["scope_id"] == "review_degraded"
    assert published["package_counts"] == fx.gate["package_counts"]
    assert outputs["report.render_pdf"]["status"] == "rendered"  # external runner double only


def test_units_execute_clean_and_gapped_flows_and_claim_every_written_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    fx = _setup_run(tmp_path / "clean", monkeypatch, degraded=False, profile=None)
    seen: list = []
    built = build_job(executor_factory=fake_executor(seen))  # default repository_root=None -> unit.job.repository_root
    outputs = run_units(fx, built)

    loaded = outputs["load.accepted_gate"]
    assert loaded["terminal_status"] == "SUCCEEDED"
    assert loaded["gaps"] == []
    assert loaded["gate_handoff"] == {"path": fx.accepted.path, "sha256": fx.accepted.sha256}
    assert loaded["gate_document"] == fx.gate_ref
    assert loaded["gate_status"] == "PUBLISHABLE"
    assert loaded["review_status"] == "COMPLETE"

    assembled = outputs["report.assemble"]
    rendered = outputs["report.render"]
    published = outputs["acceptance.publish_handoff"]
    assert rendered["settings"] == {"markdown_evidence_ids": 8, "markdown_gap_ids": 16}
    assert published["schema"] == FINAL_REPORT_HANDOFF_SCHEMA
    assert published["report_schema"] == FINAL_REPORT_SCHEMA
    assert published["terminal_status"] == "COMPLETED_WITH_GAPS"
    assert published["gaps"] == assembled["gaps"]
    assert [row["reason"].split(":")[0] for row in assembled["gaps"]] == [
        "SARIF leaves out 1 finding because 1 has no source path", "sarif_record_omitted"]
    assert published["item_count"] == 2
    assert published["poc_handoff"] is None

    report_doc = read_bound_json(fx.root, published["artifact"])
    assert report_doc["provenance"]["configuration_profile"] == {"name": "dev", "sha256": None}
    assert report_doc["renderers"]["pdf"]["state"] == "not_rendered"   # assembled before the PDF exists
    event_names = [name for name, _fields in fx.events.rows]
    assert event_names == ["FINAL_REPORT_ASSEMBLED", "FINAL_REPORT_PDF_RENDERED", "FINAL_REPORT_PUBLISHED"]
    assembled_event = fx.events.rows[0][1]
    assert assembled_event["coverage_confidence_score"] is None
    assert assembled_event["coverage_confidence_gap_reasons"] == ["domain_coverage_unknown"]
    assert assembled_event["funnel_conversion_rates"]["exposure_to_coverage_rate"] is None
    assert assembled_event["funnel_gap_reasons"]["exposure_to_coverage_rate"] == [
        "numerator_unknown", "denominator_unknown",
    ]
    assert all(row["surface_exposure"] is None and row["verified_coverage"] is None
               for row in assembled_event["radar_counts_by_axis_and_series"].values())
    assert all("surface_exposure_unknown" in reasons
               for reasons in assembled_event["radar_gap_reasons_by_axis"].values())
    assert all(row["corroborated_leads"] is None
               for row in assembled_event["radar_counts_by_axis_and_series"].values())
    assert all(reasons == ["corroborated_leads_unknown"]
               for reasons in assembled_event["radar_metric_gap_reasons_by_axis"].values())

    # The executive PDF: rendered through the container once, with the template and inputs mounted read-only.
    pdf_out = outputs["report.render_pdf"]
    assert pdf_out["status"] == "rendered" and pdf_out["gaps"] == [] and pdf_out["terminal_status"] == "SUCCEEDED"
    assert pdf_out["settings"] == {"render_pdf": True, "image_tag": IMAGE_TAG, "image_id": IMAGE_ID,
                                   "render_timeout_seconds": 600, "max_pdf_bytes": 16777216}
    command = next(argv for argv in seen if "run" in argv)
    assert IMAGE_ID in command and any("SOURCE_DATE_EPOCH" in arg for arg in command)
    mounts = [command[i + 1] for i, arg in enumerate(command) if arg == "--mount"]
    assert all(",readonly" in item for item in mounts if "dst=/scratch" not in item)
    assert any("dst=/template" in item for item in mounts) and any("dst=/input" in item for item in mounts)
    files = pdf_out["files"]
    assert read_bound(fx.root, files["pdf"]) == PDF
    assert files["latex"]["path"].endswith("out/final_report_publications/final-report.tex")
    receipt = read_bound_json(fx.root, files["receipt"])
    assert receipt["schema"] == RECEIPT_SCHEMA and receipt["status"] == "rendered"
    assert receipt["pdf_sha256"] == files["pdf"]["sha256"] and receipt["tex_sha256"] == files["latex"]["sha256"]
    assert receipt["report"] == assembled["artifact"] and receipt["source_date_epoch"] == 0
    assert receipt["tool"]["image_id"] == IMAGE_ID and receipt["execution"] is not None
    assert receipt["dossiers"] == {"certified": 0, "read": 0, "unavailable": []}
    unit_dir = fx.root / ATTEMPT / "out/final_report_publications"
    expected_render_pdf_files = sorted([
        "final-report.json", "final-report.md", "final-report.html",
        "container-execution.json", "container-stderr.bin", "container-stdout.bin", "final-report.pdf",
        "final-report.tex", "receipt.json", "report.log", "report.pdfinfo.txt",
        *(name for cid in ("a", "b", "c") for name in (
            f"executive-report-candidate-{cid}.md", f"executive-report-candidate-{cid}.html",
            f"candidate-{cid}-container-execution.json",
            f"candidate-{cid}-container-stderr.bin",
            f"candidate-{cid}-container-stdout.bin",
            f"candidate-{cid}-report.log",
            f"candidate-{cid}-report.pdfinfo.txt",
            f"executive-report-candidate-{cid}.pdf",
            f"executive-report-candidate-{cid}.tex",
            f"receipt-candidate-{cid}.json",
        )),
    ])
    assert sorted(p.name for p in unit_dir.iterdir()) == expected_render_pdf_files
    assert published["pdf"] == {"state": "rendered", "reason": receipt["reason"], "file": files["pdf"],
                                "sha256": files["pdf"]["sha256"], "latex": files["latex"], "receipt": files["receipt"]}
    tex = (fx.root / files["latex"]["path"]).read_text(encoding="utf-8")
    assert "Application security review" in tex and "Synthetic finding 0" in tex

    for art in (item for item in report_job.PRODUCES if not item.optional):
        art_dir = fx.root / ATTEMPT / "out" / art.name
        assert art_dir.is_dir() and any(art_dir.iterdir())

    # Gapped flow with explicit prod configuration_profile produces COMPLETED_WITH_GAPS and gap summaries.
    prod_sha = sha256_hex("prod-profile")
    fx_gap = _setup_run(
        tmp_path / "gapped",
        monkeypatch,
        degraded=True,
        profile={"name": "prod", "sha256": prod_sha},
    )
    built_explicit = build_job(repository_root=ROOT, executor_factory=fake_executor([], render_status=1, pdf=None))
    gap_outputs = run_units(fx_gap, built_explicit)

    pub_gap = gap_outputs["acceptance.publish_handoff"]
    assert pub_gap["terminal_status"] == "COMPLETED_WITH_GAPS"
    assert sum(gap["scope_id"] == "review_degraded" for gap in pub_gap["gaps"]) == 1
    assert not any("not_run" in (gap["scope_id"] or "") for gap in pub_gap["gaps"])
    gap_report = read_bound_json(fx_gap.root, pub_gap["artifact"])
    assert gap_report["provenance"]["configuration_profile"] == {"name": "prod", "sha256": prod_sha}
    # A failed render keeps the LaTeX, the logs and a named gap; no PDF is invented.
    pdf_gap = gap_outputs["report.render_pdf"]
    assert pdf_gap["status"] == "render_failed" and pdf_gap["terminal_status"] == "COMPLETED_WITH_GAPS"
    assert pdf_gap["files"]["pdf"] is None and pdf_gap["pdf_sha256"] is None
    assert [gap["reason"] for gap in pdf_gap["gaps"]] == ["final_report_pdf_render_failed: COMPLETED, exit=1"]
    assert pdf_gap["gaps"][0]["scope_id"] == "executive_pdf"
    assert pub_gap["gaps"].count(pdf_gap["gaps"][0]) == 1
    assert pub_gap["pdf"]["state"] == "render_failed" and pub_gap["pdf"]["file"] is None
    gap_dir = fx_gap.root / ATTEMPT / "out/final_report_publications"
    assert not (gap_dir / "final-report.pdf").exists() and (gap_dir / "final-report.tex").is_file()
    assert (gap_dir / "report.log").is_file() and not (gap_dir / "scratch").exists()
    for art in (item for item in report_job.PRODUCES if not item.optional):
        art_dir = fx_gap.root / ATTEMPT / "out" / art.name
        assert art_dir.is_dir() and any(art_dir.iterdir())


def _log_model_call(root: Path, sequence: int, *, input_tokens: int | None = 1_000_000) -> None:
    log = root / "data/logs/pipeline.jsonl"
    log.parent.mkdir(parents=True, exist_ok=True)
    with log.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps({
            "event_type": "MODEL_CALL_COMPLETED", "sequence": sequence, "run_id": root.name,
            "job_id": "job_inference_security_review", "attempt_id": "attempt_0001",
            "details": {"model_invocation_id": f"call-{sequence}", "provider": "anthropic",
                        "model": "claude-sonnet-5.5", "terminal_status": "SUCCEEDED",
                        "input_tokens": input_tokens, "output_tokens": 100_000, "cache_tokens": 0},
        }) + "\n")


def test_report_costs_are_the_calls_logged_when_the_gate_was_loaded(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    fx = _setup_run(tmp_path, monkeypatch, render_pdf=False)
    _log_model_call(fx.root, 1)
    _log_model_call(fx.root, 2, input_tokens=None)
    outputs: dict[str, Any] = {}
    for unit in build_job(executor_factory=fake_executor([])).units:
        outputs[unit.unit_id] = unit.handler(fx.unit(unit.unit_id, outputs))
        if unit.unit_id == "load.accepted_gate":
            _log_model_call(fx.root, 3)  # a later call must not make publication disagree with assembly

    report = read_bound_json(fx.root, outputs["acceptance.publish_handoff"]["artifact"])
    costs = report["effectiveness_funnel"]["costs"]
    assert (costs["dispatched_calls"], costs["input_tokens"], costs["output_tokens"]) == (2, 1_000_000, 200_000)
    assert costs["estimated_usd_cost"] > 0
    assert costs["pricing_complete"] is False and costs["missing_usage_calls"] == 1
    assert [row["job_id"] for row in costs["by_job"]] == ["job_inference_security_review"]
    out = fx.root / ATTEMPT / "out/final_report_publications"
    markdown = (out / "final-report.md").read_text(encoding="utf-8")
    html = (out / "final-report.html").read_text(encoding="utf-8")
    assert "across 2 dispatched / 0 reused calls" in markdown
    for text in (markdown, html):
        assert "1 calls reported incomplete token counts, so the estimate is low" in text
        assert "logged before this report was assembled" in text


@pytest.mark.parametrize(("log", "known", "markdown_text", "html_text"), [
    (None, False, "N/A (this run's model call log could not be read)", "N/A (call log not readable)"),
    ("", True, "no model calls were logged before this report was assembled", "none logged before assembly"),
], ids=["no-log", "no-calls"])
def test_a_missing_call_log_is_not_reported_as_a_free_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, log: str | None, known: bool, markdown_text: str, html_text: str,
) -> None:
    fx = _setup_run(tmp_path, monkeypatch, render_pdf=False)
    if log is not None:
        (fx.root / "data/logs").mkdir(parents=True, exist_ok=True)
        (fx.root / "data/logs/pipeline.jsonl").write_text(log, encoding="utf-8")
    outputs = run_units(fx, build_job(executor_factory=fake_executor([])))
    report = read_bound_json(fx.root, outputs["acceptance.publish_handoff"]["artifact"])
    assert report["effectiveness_funnel"]["costs"]["pricing_complete"] is known
    out = fx.root / ATTEMPT / "out/final_report_publications"
    assert markdown_text in (out / "final-report.md").read_text(encoding="utf-8").replace("&#39;", "'")
    assert html_text in (out / "final-report.html").read_text(encoding="utf-8")


def test_assemble_render_and_publish_integrity_guards_fail_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    fx = _setup_run(tmp_path, monkeypatch)
    built = build_job(executor_factory=fake_executor([]))
    loaded = built.units[0].handler(fx.unit("load.accepted_gate"))
    assembled = built.units[1].handler(fx.unit("report.assemble", {"load.accepted_gate": loaded}))
    rendered = built.units[2].handler(
        fx.unit("report.render", {"load.accepted_gate": loaded, "report.assemble": assembled})
    )
    pdf = built.units[3].handler(
        fx.unit("report.render_pdf", {"load.accepted_gate": loaded, "report.assemble": assembled})
    )
    all_outputs = {
        "load.accepted_gate": loaded,
        "report.assemble": assembled,
        "report.render": rendered,
        "report.render_pdf": pdf,
    }
    publish = built.units[4]

    # 1. Schema error in _check is rejected with IntegrityError.
    bad_schemas = SimpleNamespace(errors=lambda _name, _doc: ["bad field one", "bad field two"])
    with pytest.raises(IntegrityError, match="final-report does not satisfy its schema: bad field one"):
        report_job._check(bad_schemas, "final-report", {})  # type: ignore[arg-type]

    # 2. Non-deterministic render_markdown is rejected during report.render.
    calls = iter(["first pass\n", "second pass\n"])
    with monkeypatch.context() as mp:
        mp.setattr(report_job, "render_markdown", lambda *_a, **_kw: next(calls))
        with pytest.raises(IntegrityError, match="report rendering is not deterministic"):
            built.units[2].handler(fx.unit("report.render", {"load.accepted_gate": loaded, "report.assemble": assembled}))

    # 3. Markdown bytes that match their artifact_ref sha256 (forged re-pin) but not final-report.json fail publish.
    md_path = fx.root / rendered["artifact"]["path"]
    original_md = md_path.read_bytes()
    atomic_bytes(md_path, original_md + b"\nforged trailing line\n")
    forged_rendered = {**rendered, "artifact": artifact_ref(fx.root, md_path)}
    with pytest.raises(IntegrityError, match="final-report.md is not the rendering of final-report.json"):
        publish.handler(
            fx.unit("acceptance.publish_handoff", {**all_outputs, "report.render": forged_rendered})
        )
    atomic_bytes(md_path, original_md)

    # 4. Report JSON whose provenance.gate_handoff disagrees with load.accepted_gate fails publish,
    #    even when final-report.md was deterministically rendered from that forged JSON and re-pinned.
    json_path = fx.root / assembled["artifact"]["path"]
    original_report = read_bound_json(fx.root, assembled["artifact"])
    forged_report = deepcopy(original_report)
    forged_report["provenance"]["gate_handoff"] = {"path": "data/other-gate.json", "sha256": "b" * 64}
    atomic_json(json_path, forged_report)
    forged_md = report_job.render_markdown(forged_report, evidence_ids=8, gap_ids=16).encode("utf-8")
    atomic_bytes(md_path, forged_md)
    forged_outputs = {
        "load.accepted_gate": loaded,
        "report.assemble": {**assembled, "artifact": artifact_ref(fx.root, json_path)},
        "report.render": {**rendered, "artifact": artifact_ref(fx.root, md_path)},
        "report.render_pdf": pdf,
    }
    with pytest.raises(IntegrityError, match="final report is not bound to the accepted gate handoff"):
        publish.handler(fx.unit("acceptance.publish_handoff", forged_outputs))

    # Restore valid JSON/MD, then tamper a gate-bound input file: publish re-verifies gate bindings.
    atomic_json(json_path, original_report)
    atomic_bytes(md_path, original_md)
    bound_input = fx.root / fx.verified["inputs"]["claim_ledger"]["path"]
    bound_input.write_bytes(b"tampered after gate acceptance")
    with pytest.raises(IntegrityError, match="changed after acceptance"):
        publish.handler(fx.unit("acceptance.publish_handoff", all_outputs))
    atomic_bytes(bound_input, canonical_json({"input": "claim_ledger"}))

    # 6. The executive PDF files are re-proved: a re-pinned LaTeX that is not the rendering of the JSON plus the
    #    bound dossiers, a receipt that hashes other bytes, and a PDF published without a rendered receipt all fail.
    tex_path = fx.root / pdf["files"]["latex"]["path"]
    original_tex = tex_path.read_bytes()
    tampered = original_tex.replace(b"Application security review", b"Edited report")
    assert tampered != original_tex
    atomic_bytes(tex_path, tampered)
    forged_pdf = {**pdf, "files": {**pdf["files"], "latex": artifact_ref(fx.root, tex_path)}}
    with pytest.raises(IntegrityError, match="final-report.tex is not the rendering"):
        publish.handler(fx.unit("acceptance.publish_handoff", {**all_outputs, "report.render_pdf": forged_pdf}))
    atomic_bytes(tex_path, original_tex)
    receipt_path = fx.root / pdf["files"]["receipt"]["path"]
    original_receipt = receipt_path.read_bytes()
    forged_receipt = {**read_bound_json(fx.root, pdf["files"]["receipt"]), "pdf_sha256": "c" * 64}
    atomic_json(receipt_path, forged_receipt)
    forged_pdf = {**pdf, "files": {**pdf["files"], "receipt": artifact_ref(fx.root, receipt_path)}}
    with pytest.raises(IntegrityError, match="without the PDF it hashes"):
        publish.handler(fx.unit("acceptance.publish_handoff", {**all_outputs, "report.render_pdf": forged_pdf}))
    atomic_json(receipt_path, {**forged_receipt, "pdf_sha256": None, "status": "render_failed",
                               "files": {**forged_receipt["files"], "pdf": None}})
    forged_pdf = {**pdf, "files": {**pdf["files"], "receipt": artifact_ref(fx.root, receipt_path)}}
    with pytest.raises(IntegrityError, match="published without a rendered receipt"):
        publish.handler(fx.unit("acceptance.publish_handoff", {**all_outputs, "report.render_pdf": forged_pdf}))
    atomic_bytes(receipt_path, original_receipt)
    pdf_path = fx.root / pdf["files"]["pdf"]["path"]
    atomic_bytes(pdf_path, b"%PDF-1.5 truncated without a trailer")
    forged_receipt = {**read_bound_json(fx.root, pdf["files"]["receipt"]), "pdf_sha256": file_sha256(pdf_path)}
    atomic_json(receipt_path, forged_receipt)
    forged_pdf = {**pdf, "files": {**pdf["files"], "pdf": artifact_ref(fx.root, pdf_path),
                                   "receipt": artifact_ref(fx.root, receipt_path)}}
    with pytest.raises(IntegrityError, match="not a valid PDF"):
        publish.handler(fx.unit("acceptance.publish_handoff", {**all_outputs, "report.render_pdf": forged_pdf}))

    # 5. Missing/corrupt configuration manifest fails _configuration_profile closed.
    (fx.root / "data/configuration/manifest.json").write_text("not-json", encoding="utf-8")
    with pytest.raises(ValueError, match="resolved configuration manifest is unavailable"):
        report_job._configuration_profile(fx.root)


def test_a_latex_source_over_the_renderer_limit_costs_the_pdf_and_not_the_report(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    fx = _setup_run(tmp_path, monkeypatch, max_pdf_bytes=1000)
    outputs = run_units(fx, build_job(executor_factory=lambda *a: pytest.fail("too large to render")))
    pdf = outputs["report.render_pdf"]
    assert pdf["status"] == "render_failed" and pdf["terminal_status"] == "COMPLETED_WITH_GAPS"
    assert "more than max_pdf_bytes=1000" in pdf["gaps"][0]["reason"]
    assert (fx.root / pdf["files"]["latex"]["path"]).stat().st_size > 1000
    assert outputs["acceptance.publish_handoff"]["pdf"]["state"] == "render_failed"


def test_render_pdf_disabled_by_policy_keeps_latex_and_names_the_gap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    fx = _setup_run(tmp_path, monkeypatch, render_pdf=False)
    outputs = run_units(fx, build_job(executor_factory=lambda *a: pytest.fail("render_pdf = false must not render")))
    pdf = outputs["report.render_pdf"]
    assert pdf["status"] == "not_rendered" and pdf["files"]["pdf"] is None
    assert [gap["reason"] for gap in pdf["gaps"]] == ["final_report_pdf_disabled_by_policy"]
    assert pdf["gaps"][0]["scope_id"] == "executive_pdf"
    assert pdf["terminal_status"] == "COMPLETED_WITH_GAPS"
    receipt = read_bound_json(fx.root, pdf["files"]["receipt"])
    assert receipt["status"] == "not_rendered" and receipt["execution"] is None and "version" not in receipt["tool"]
    assert (fx.root / pdf["files"]["latex"]["path"]).is_file()
    published = outputs["acceptance.publish_handoff"]
    assert published["terminal_status"] == "COMPLETED_WITH_GAPS"
    assert published["gaps"] == [*outputs["report.render_pdf"]["gaps"], *outputs["report.assemble"]["gaps"]]
    assert published["pdf"]["state"] == "not_rendered" and "disabled by policy" in published["pdf"]["reason"]
    unit_dir = fx.root / ATTEMPT / "out/final_report_publications"
    assert sorted(p.name for p in unit_dir.iterdir()) == sorted([
        "final-report.json", "final-report.md", "final-report.html", "final-report.tex", "receipt.json",
        *(name for cid in ("a", "b", "c") for name in (
            f"executive-report-candidate-{cid}.md", f"executive-report-candidate-{cid}.html",
            f"executive-report-candidate-{cid}.tex", f"receipt-candidate-{cid}.json",
        )),
    ])


@pytest.mark.parametrize("tamper", ["result", "metadata"])
def test_sarif_publication_uses_only_certified_findings_and_reproves_bytes(tmp_path, monkeypatch, tamper):
    fx = _setup_run(tmp_path, monkeypatch, dossier=True, render_pdf=False)
    built = build_job(executor_factory=lambda *a: pytest.fail("PDF disabled"))
    outputs = run_units(fx, built)
    published = outputs["acceptance.publish_handoff"]
    sarif = read_bound_json(fx.root, published["sarif"])
    results = sarif["runs"][0]["results"]
    assert len(results) == 1  # Supported backlog is not exported as a confirmed finding.
    assert results[0]["properties"]["finding_id"] == fx.dossier["finding"]["finding_package_id"]
    assert results[0]["properties"]["reachability"] == "unknown"
    assert results[0]["locations"][0]["physicalLocation"] == {
        "artifactLocation": {"uri": "src/parser.c"}, "region": {"startLine": 40, "endLine": 52}}
    assert EXCERPT not in read_bound(fx.root, published["sarif"]).decode()
    assert fx.dossier["taint_path_timeline"] == [] and fx.dossier["remediation"] == []
    assert "codeFlows" not in results[0] and "fixes" not in results[0]
    identity = fx.dossier["finding"]["finding_package_id"]
    accounting = read_bound_json(fx.root, published["sarif_result"])
    assert accounting["terminal_status"] == "SUCCEEDED" and accounting["gaps"] == []
    assert [row["reason"] for row in sarif["runs"][0]["properties"]["optional_capability_limitations"]] == [
        f"sarif_codeflow_omitted:{identity}:ordered_trace_not_in_accepted_dossier_contract",
        f"sarif_fix_omitted:{identity}:qualified_remediation_not_available",
    ]
    path = fx.root / published["sarif"]["path"]
    if tamper == "metadata":
        del sarif["runs"][0]["properties"]["optional_capability_limitations"]
    else:
        sarif["runs"][0]["results"][0]["level"] = "note"
    atomic_json(path, sarif)
    outputs["report.assemble"]["sarif"] = artifact_ref(fx.root, path)
    with pytest.raises(IntegrityError, match="SARIF does not match"):
        built.units[-1].handler(fx.unit("acceptance.publish_handoff", outputs))


def test_bound_dossier_narrative_reaches_the_pdf_source_without_its_excerpt(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    fx = _setup_run(tmp_path, monkeypatch, dossier=True)
    outputs = run_units(fx, build_job(executor_factory=fake_executor([])))
    pdf = outputs["report.render_pdf"]
    assert pdf["status"] == "rendered" and pdf["gaps"] == []
    receipt = read_bound_json(fx.root, pdf["files"]["receipt"])
    assert receipt["dossiers"] == {"certified": 1, "read": 1, "unavailable": []}
    tex = (fx.root / pdf["files"]["latex"]["path"]).read_text(encoding="utf-8")
    assert "attacker{-}controlled length reaches a fixed{-}size copy" in tex
    assert "lines 40{-}52" in tex and "CWE{-}120" in tex and "memory corruption" in tex
    assert EXCERPT not in tex and "SECRET_EXCERPT" not in tex
    published = outputs["acceptance.publish_handoff"]
    assert published["terminal_status"] == "SUCCEEDED"
    sarif_gaps = read_bound_json(fx.root, published["sarif_result"])["gaps"]
    assert published["gaps"] == sarif_gaps
    identity = fx.dossier["finding"]["finding_package_id"]
    assert sarif_gaps == []
    sarif = read_bound_json(fx.root, published["sarif"])
    assert [row["reason"] for row in sarif["runs"][0]["properties"]["optional_capability_limitations"]] == [
        f"sarif_codeflow_omitted:{identity}:ordered_trace_not_in_accepted_dossier_contract",
        f"sarif_fix_omitted:{identity}:qualified_remediation_not_available",
    ]


def test_tampered_or_unbound_claimed_dossier_fails_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    fx = _setup_run(tmp_path / "tampered", monkeypatch, dossier=True)
    built = build_job(executor_factory=fake_executor([]))
    loaded = built.units[0].handler(fx.unit("load.accepted_gate"))
    assembled = built.units[1].handler(fx.unit("report.assemble", {"load.accepted_gate": loaded}))
    rendered = built.units[2].handler(fx.unit("report.render", {"load.accepted_gate": loaded, "report.assemble": assembled}))
    pdf = built.units[3].handler(fx.unit("report.render_pdf", {"load.accepted_gate": loaded, "report.assemble": assembled}))
    json_ref = fx.verified["attachments"]["dossiers"][0]["files"]["json"]
    tampered = {**fx.dossier, "statement": "edited after the gate accepted it"}
    atomic_json(fx.root / json_ref["path"], tampered)
    with pytest.raises(IntegrityError, match="changed after acceptance"):
        built.units[3].handler(fx.unit("report.render_pdf", {
            "load.accepted_gate": loaded, "report.assemble": assembled}))
    with pytest.raises(IntegrityError, match="changed after acceptance"):
        built.units[4].handler(fx.unit("acceptance.publish_handoff", {
            "load.accepted_gate": loaded, "report.assemble": assembled, "report.render": rendered,
            "report.render_pdf": pdf}))

    # A dossier reference outside the gate's binding set is never read: the binder fails closed before the read.
    atomic_json(fx.root / json_ref["path"], fx.dossier)
    report = read_bound_json(fx.root, assembled["artifact"])
    with pytest.raises(IntegrityError, match="is not bound by the accepted gate"):
        bind_dossiers(fx.root, report, [])
    assert bind_dossiers(fx.root, report, read_bound_json(fx.root, loaded["gate_document"])["bindings"])[0].document == fx.dossier


def test_final_report_resolves_attempt_operational_configuration_revision(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    from dataclasses import replace as dc_replace
    import hashlib
    import json
    from appsec_review.config.operational import operational_changes
    from appsec_review.runtime import configuration as runtime_config
    from appsec_review.runtime.configuration import CONFIGURATION_SCHEMA, REVISION_SCHEMA

    expected_profile = {"name": "wsollers1-dev", "sha256": sha256_hex("profile-wsollers1")}
    fx = _setup_run(
        tmp_path / "rev",
        monkeypatch,
        profile=expected_profile,
        render_pdf=False,
    )
    source_toml = b"# synthetic source toml\n"
    source_sha = hashlib.sha256(source_toml).hexdigest()
    base_bytes = (fx.root / "data/configuration/resolved.json").read_bytes()
    base_doc = json.loads(base_bytes.decode("utf-8"))
    base_sha = hashlib.sha256(base_bytes).hexdigest()
    atomic_bytes(fx.root / "data/configuration/appsec-review.toml", source_toml)
    atomic_json(
        fx.root / "data/configuration/manifest.json",
        {
            "schema": CONFIGURATION_SCHEMA,
            "source_sha256": source_sha,
            "resolved_sha256": base_sha,
            "sources": [],
            "source_layers": [],
        },
    )

    rev_doc = deepcopy(base_doc)
    rev_doc["jobs"][JOB_ID]["settings"]["render_timeout_seconds"] = 240
    changes = operational_changes(base_doc, rev_doc)
    assert changes
    rev_bytes = canonical_json(rev_doc)
    rev_sha = hashlib.sha256(rev_bytes).hexdigest()
    rev_dir = fx.root / "data/configuration/revisions" / rev_sha
    atomic_bytes(rev_dir / "appsec-review.toml", source_toml)
    atomic_bytes(rev_dir / "resolved.json", rev_bytes)
    atomic_json(
        rev_dir / "manifest.json",
        {
            "schema": REVISION_SCHEMA,
            "base_resolved_sha256": base_sha,
            "source_sha256": source_sha,
            "resolved_sha256": rev_sha,
            "resolved": {"path": "resolved.json", "sha256": rev_sha},
            "sources": [],
            "source_layers": [],
            "operational_changes": changes,
        },
    )

    snap_calls: list[tuple[str | None, Path]] = []
    real_snapshot = runtime_config.configuration_snapshot

    def spy_snapshot(run_root: Path, resolved_sha256: str | None = None):
        snap = real_snapshot(run_root, resolved_sha256)
        snap_calls.append((resolved_sha256, snap.directory / 'resolved.json'))
        return snap

    monkeypatch.setattr(report_job, "configuration_snapshot", spy_snapshot)

    assert report_job._configuration_profile(fx.root, rev_sha) == expected_profile
    assert snap_calls[-1] == (rev_sha, rev_dir / "resolved.json")

    with pytest.raises(ValueError, match="requested configuration revision is unavailable"):
        report_job._configuration_profile(fx.root, "0" * 64)

    built = build_job(executor_factory=fake_executor([]))
    loaded = built.units[0].handler(fx.unit("load.accepted_gate"))
    unit_ctx = fx.unit("report.assemble", {"load.accepted_gate": loaded})
    rev_job_ctx = dc_replace(unit_ctx.job, resolved_config_sha256=rev_sha)
    rev_unit_ctx = dc_replace(unit_ctx, job=rev_job_ctx)
    assembled = built.units[1].handler(rev_unit_ctx)
    assert snap_calls[-1] == (rev_sha, rev_dir / "resolved.json")
    report = read_bound_json(fx.root, assembled["artifact"])
    assert report["provenance"]["configuration_profile"] == expected_profile
