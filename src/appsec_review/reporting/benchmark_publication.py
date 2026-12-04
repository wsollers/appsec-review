"""Publish a benchmark measurement, its generated figures and the offline PDF receipt."""
from __future__ import annotations

from pathlib import Path
import shutil
from typing import Any

from appsec_review.config.efficacy_report import EfficacyReportSettings
from appsec_review.reporting.benchmark_evidence import sha256
from appsec_review.reporting.model import Block, Document, Heading, Note, PngFigure
from appsec_review.reporting.smoke_benchmark import MAX_RUNS, RUNS_PER_SHEET, SCHEMA
from appsec_review.reporting.smoke_effectiveness import ExecutorFactory, render_latex_pdf_with_receipt
from appsec_review.storage import atomic_bytes, canonical_json

DIRECTORY = Path("data/efficacy/smoke-benchmark")
RENDERER = "appsec_review.reporting.smoke_benchmark/1"
RECEIPT = "benchmark.receipt.json"
RECEIPT_SCHEMA = "appsec-review/smoke-benchmark-receipt/1"


def _document(payload: dict, pages: dict[str, bytes], digest: str) -> Document:
    from .benchmark_charts import TITLES
    blocks: list[Block] = []
    for filename in pages:
        slug, page = filename[:-4].rsplit("-", 1)
        title = TITLES[slug]
        blocks.extend((Heading(1, title, filename[:-4], f"Series sheet {page}", new_page=True),
                       PngFigure(filename, title)))
    blocks.append(Heading(1, "Event key and evidence limits", "benchmark-events", new_page=True))
    blocks.append(Note("Markers identify the first observed affected run, not the cause of an outcome."))
    if not payload["events"]:
        blocks.append(Note("No sourced changes were recorded in the displayed series."))
    for event in payload["events"]:
        change = ""
        if "before" in event:
            change = f": {str(event['before'])[:12]} to {str(event['after'])[:12]}"
        refs = ", ".join(r[:12] for r in event["source_refs"])
        source = f"{event['source']}; " if "source" in event else ""
        blocks.append(Note(f"{event['key']} | {event['first_run_id']} | {event['label']}{change} ({source}sha256 {refs})"))
    if payload["omitted_earlier_runs"]:
        blocks.append(Note(f"Window: {payload['omitted_earlier_runs']} earlier archived runs omitted."))
    gaps = tuple(f"{row['run_id']} | {gap}" for row in payload["rows"] for gap in row["gaps"])
    blocks.extend(Note(gap) for gap in gaps)
    blocks.append(Note("Full run, key, configuration, event and evidence identities are in benchmark.json. "
                       "No cases is an observed zero denominator, not a measured zero rate."))
    return Document("Smoke benchmark", payload["run_id"], payload["repository"],
                    "DEGRADED" if gaps else "COMPLETE", "supported" if gaps else "confirmed",
                    0, digest, tuple(blocks), gaps, renderer=RENDERER, head_label="measurement sha256")


def output_dir(run: Path, export: Path | None) -> Path:
    owned = run / DIRECTORY
    if owned.resolve() != run.resolve() / DIRECTORY:
        raise ValueError("benchmark output escapes run-owned directory")
    if export is None:
        return owned
    dest = Path(export) / "smoke-benchmark"
    if dest.is_symlink():
        raise ValueError("linked benchmark export directory")
    return dest


def clear_outputs(directory: Path) -> None:
    # Only filenames owned by this producer; never follow a manifest-provided path.
    for name in (RECEIPT, "benchmark.pdf", "benchmark.tex", "benchmark.json", "benchmark.latex.log", "benchmark.pdfinfo.txt"):
        (directory / name).unlink(missing_ok=True)
    for slug in ("run-efficacy", "model-comparison", "actual-vs-key", "team-scorecard"):
        for page in range(1, (MAX_RUNS + RUNS_PER_SHEET - 1) // RUNS_PER_SHEET + 1):
            (directory / f"{slug}-{page}.png").unlink(missing_ok=True)


def publish_benchmark(run: Path, measurement: dict[str, Any], settings: EfficacyReportSettings, *,
                      render_pdf: bool, repository_root: Path, executor_factory: ExecutorFactory) -> dict:
    if measurement.get("schema") != SCHEMA or measurement.get("run_id") != run.name:
        raise ValueError("foreign benchmark measurement")
    out = output_dir(run, None)
    raw = canonical_json(measurement)
    digest = sha256(raw)
    atomic_bytes(out / "benchmark.json", raw)
    from PIL import __version__ as pillow_version
    from .benchmark_charts import chart_pages
    pages = chart_pages(measurement)
    doc = _document(measurement, pages, digest)
    receipt = render_latex_pdf_with_receipt(
        run_root=run, out_dir=out, document=doc, chart_assets=pages,
        chart_image_pin=measurement["rows"][-1]["report_image"], tex_name="benchmark.tex",
        pdf_name="benchmark.pdf", log_name="benchmark.latex.log", pdfinfo_name="benchmark.pdfinfo.txt",
        receipt_name=RECEIPT, receipt_schema=RECEIPT_SCHEMA, renderer_id=RENDERER,
        render_pdf=render_pdf, repository_root=repository_root, executor_factory=executor_factory,
        timeout_seconds=settings.timeout_seconds, max_tex_bytes=settings.max_tex_bytes,
        max_pdf_bytes=settings.max_pdf_bytes)
    receipt.update(measurement_sha256=digest, chart_renderer=f"Pillow/{pillow_version}",
                   answer_key_sha256=measurement["answer_key_sha256"], source_revision=measurement["source_revision"],
                   measurement_gaps=list(doc.named_gaps))
    receipt["files"].append("benchmark.json")
    atomic_bytes(out / RECEIPT, canonical_json(receipt))
    return receipt


def failure_receipt(run: Path, key_sha256: str, error: Exception) -> dict:
    out = output_dir(run, None)
    # Measurement did not depend on rendering; preserve any current inputs for diagnosis.
    (out / "benchmark.pdf").unlink(missing_ok=True)
    files = [p for p in (out / "benchmark.json", out / "benchmark.tex") if p.is_file()]
    receipt = {"schema": RECEIPT_SCHEMA, "run_id": run.name, "status": "render_failed",
               "named_gaps": [f"{type(error).__name__}: {str(error)[:240]}"], "answer_key_sha256": key_sha256,
               "files": [p.name for p in files] + [RECEIPT], "input_sha256": {p.name: sha256(p.read_bytes()) for p in files}}
    atomic_bytes(out / RECEIPT, canonical_json(receipt))
    return receipt


def export_outputs(run: Path, export: Path, receipt: dict) -> None:
    owned, dest = output_dir(run, None), output_dir(run, export)
    if dest.resolve() != owned.resolve():
        dest.mkdir(exist_ok=True, parents=True)
        clear_outputs(dest)
        for name in receipt["files"]:
            shutil.copyfile(owned / name, dest / name)
