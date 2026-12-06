"""Last, operator-only Python job: admit a completed run, measure once and publish its benchmark."""
from __future__ import annotations

import json
import os
from pathlib import Path

from appsec_review.config.efficacy_report import EfficacyReportSettings
from appsec_review.container_runtime.executor import ContainerExecutor
from appsec_review.reporting import benchmark_publication as publication
from appsec_review.reporting.benchmark_evidence import (
    Admission, Attempt, BenchmarkGap, Evidence, admit, binding, is_digest, require, sha256,
)
from appsec_review.reporting.run_over_run_report import JSON_NAME, OUTPUT_DIRECTORY
from appsec_review.reporting.smoke_benchmark import SCHEMA, measure_benchmark
from appsec_review.reporting.smoke_effectiveness import ExecutorFactory, build_smoke_effectiveness
from appsec_review.reporting.smoke_score import load_answer_key, score_run
from appsec_review.storage import atomic_json, canonical_json
from appsec_review.storage.lock import bounded_file_lock

CATALOG_ENV = "APPSEC_BENCHMARK_CATALOG"
ROR = (OUTPUT_DIRECTORY / JSON_NAME).as_posix()


def delivery(run: Path, key_sha: str) -> dict:
    """Bind the final source, publication and telemetry, not a mutable run-name hint."""
    ev = Evidence(run)
    repo, rev = binding(ev)
    for job in ("job_final_publication_gate", "job_final_report_publication"):
        Attempt(ev, job)
    pointer_pins = {k.split("/")[2]: v for k, v in ev.sources.items() if k.endswith("/handoff.json")}
    if not pointer_pins:
        pointer_pins = {
            k.split("/")[1]: v
            for k, v in ev.sources.items()
            if k.startswith("jobs/") and len(k.split("/")) == 5 and k.endswith("/status.json")
        }
    telemetry = ev.run_doc("data/telemetry/summary.json", "appsec-review/run-metrics/7")
    require(telemetry.get("event_counts", {}).get("RUN_COMPLETED", 0) > 0, "missing completed-run telemetry")
    return {"run_id": run.name, "repository": repo, "revision": rev, "target_snapshot": ev.target_snapshot,
            "answer_key_sha256": key_sha, "handoffs": pointer_pins}


def measure_current(run: Path, admission: Admission, runs: Path, history: Path, guide: Path, ror: dict,
                    scores: tuple[dict, dict] | None = None) -> dict:
    if scores is None:
        key = load_answer_key(admission.key_path)
        require(sha256(canonical_json(key).removesuffix(b"\n")) == admission.canonical_key_sha256,
                "key changed after admission")
        score = score_run(run, key)
        scores = score, build_smoke_effectiveness(run, key_path=admission.key_path, score=score)
    payload = measure_benchmark(run, admission, runs_dir=runs, history_root=history, guide=guide, ror=ror,
                                scores=scores)
    require(payload["rows"][-1]["key_sha256"] == admission.key_sha256, "no score bound to admitted key")
    payload["scoring"] = {"score_sha256": sha256(canonical_json(scores[0])),
                          "effectiveness_sha256": sha256(canonical_json(scores[1]))}
    return payload


def _read_success(dest: Path, token: str, pdf: bool, max_pdf_bytes: int) -> dict | None:
    """A receipt alone isn't delivery: a missing/changed output requires report-only repair."""
    ev = Evidence(dest)
    try:
        receipt = ev.doc(publication.RECEIPT, limit=1 << 20)
        if (receipt["schema"] != publication.RECEIPT_SCHEMA or receipt.get("delivery_sha256") != token
                or sha256(canonical_json(receipt.get("delivery"))) != token
                or receipt["status"] != ("rendered" if pdf else "latex_only")):
            return None
        if not isinstance(receipt.get("chart_sha256"), dict) or not isinstance(receipt.get("files"), list):
            return None
        pins = [receipt["measurement_sha256"], receipt["tex_sha256"], *receipt["chart_sha256"].values()]
        if pdf:
            pins.append(receipt["pdf_sha256"])
        if not all(map(is_digest, pins)):
            return None
        measurement = ev.doc("benchmark.json", pin=receipt["measurement_sha256"])
        if receipt["run_id"] != measurement["run_id"] or measurement["schema"] != SCHEMA:
            return None
        from .benchmark_charts import TITLES
        from .smoke_benchmark import RUNS_PER_SHEET, MAX_RUNS
        n = len(measurement["rows"])
        if not 1 <= n <= MAX_RUNS:
            return None
        sheets = (n + RUNS_PER_SHEET - 1) // RUNS_PER_SHEET
        names = {f"{name}-{p}.png" for name in TITLES for p in range(1, sheets + 1)}
        if names != set(receipt["chart_sha256"]):
            return None
        required = {publication.RECEIPT, "benchmark.json", "benchmark.tex", *names}
        if pdf:
            required.add("benchmark.pdf")
        allowed = required | {"benchmark.latex.log", "benchmark.pdfinfo.txt"}
        if not required <= set(receipt["files"]) <= allowed:
            return None
        if any((dest / name).is_symlink() or not (dest / name).is_file() for name in receipt["files"]):
            return None
        for name in names:
            ev.read(name, pin=receipt["chart_sha256"][name], limit=2 << 20)
        ev.read("benchmark.tex", pin=receipt["tex_sha256"])
        if not pdf and (dest / "benchmark.pdf").exists():
            return None
        if pdf:
            ev.read("benchmark.pdf", pin=receipt["pdf_sha256"], limit=max_pdf_bytes)
        return receipt
    except (OSError, ValueError, TypeError, KeyError):
        return None  # not a reusable delivery; regenerate under the lock


def _retry_measurement(dest: Path, context: dict, ror: dict) -> dict | None:
    ev = Evidence(dest)
    try:
        r = ev.doc(publication.RECEIPT, limit=1 << 20)
        digest = r.get("measurement_sha256")
        if (r.get("schema") != publication.RECEIPT_SCHEMA or r.get("status") != "render_failed"
                or r.get("delivery") != context or not is_digest(digest)):
            return None
        data = ev.doc("benchmark.json", pin=digest)
        if (data.get("schema") == SCHEMA and data.get("run_id") == context["run_id"]
                and data.get("run_over_run_sha256") == sha256(canonical_json(ror))):
            return data
    except (OSError, ValueError, TypeError):
        pass  # retry must remeasure if the previous measurement is missing or damaged
    return None


def finish_benchmark(run: Path, settings: EfficacyReportSettings, *, repository_root: Path,
                     runs_dir: Path, history_root: Path, guide: Path, render_pdf: bool,
                     ror: dict | None = None, admission: Admission | None = None,
                     scores: tuple[dict, dict] | None = None,
                     completed_handoffs: dict[str, str] | None = None,
                     executor_factory: ExecutorFactory = ContainerExecutor) -> tuple[dict | None, str | None]:
    if not settings.enabled or not settings.auto_smoke_score:
        return None, "benchmark reporting disabled"
    require(not run.is_symlink() and run.resolve().parent == runs_dir.resolve(), "foreign benchmark run root")
    env_catalog = os.environ.get(CATALOG_ENV, "")
    isolated = CATALOG_ENV in os.environ
    if isolated:
        catalog = json.loads(env_catalog) if env_catalog else {"keys": {}}
        if not catalog["keys"]:
            return None, "no deployed operator smoke key catalog"
        if catalog["guide_setting"] != settings.smoke_guide_dir:
            return None, "run selects a different guide from the deployed operator key catalog"
        try:
            repo, rev = binding(Evidence(run))
        except (OSError, ValueError, KeyError, TypeError) as exc:
            return None, str(exc)
        key_sha = catalog["keys"].get(f"{repo}@{rev}")
        if not is_digest(key_sha):
            return None, "no unique deployed key for this repository and revision"
    else:
        try:
            admission = admission or admit(run, guide)
        except BenchmarkGap as exc:
            return None, str(exc)
        key_sha = admission.key_sha256
    try:
        context = delivery(run, key_sha)
    except (OSError, ValueError, KeyError, TypeError) as exc:
        return None, f"benchmark completion unavailable: {str(exc)[:160]}"
    if completed_handoffs is not None and any(completed_handoffs.get(k) != pin for k, pin in context["handoffs"].items()):
        return None, "completion did not bind these source, gate and final report handoffs"
    token = sha256(canonical_json(context))
    dest = publication.output_dir(run, None)
    lock = dest / ".delivery.lock"
    require(not lock.is_symlink(), "linked benchmark lock")
    with bounded_file_lock(lock, settings.timeout_seconds):
        require(delivery(run, key_sha) == context, "completion pins changed before publication")
        prior = _read_success(dest, token, render_pdf, settings.max_pdf_bytes)
        if prior is not None:
            return prior, None
        try:
            if ror is None:
                ror = Evidence(run).doc(ROR)
            measured = _retry_measurement(dest, context, ror)
            publication.clear_outputs(dest)
            if measured is None:
                if isolated:
                    from .benchmark_scorer import launch
                    measured = launch(run, runs_dir, history_root, catalog, context, ror, settings.timeout_seconds)
                else:
                    assert admission is not None
                    measured = measure_current(run, admission, runs_dir, history_root, guide, ror, scores)
            require(delivery(run, key_sha) == context and measured["repository"] == context["repository"]
                    and measured["source_revision"] == context["revision"]
                    and measured["answer_key_sha256"] == key_sha and measured["target_snapshot"] == context["target_snapshot"]
                    and measured["run_over_run_sha256"] == sha256(canonical_json(ror)), "benchmark inputs changed")
            receipt = publication.publish_benchmark(run, measured, settings, render_pdf=render_pdf,
                                                     repository_root=repository_root, executor_factory=executor_factory)
        except (OSError, ValueError, RuntimeError, TypeError, KeyError, ImportError) as exc:
            receipt = publication.failure_receipt(run, key_sha, exc)
        receipt.update(delivery=context, delivery_sha256=token)
        atomic_json(dest / publication.RECEIPT, receipt)
        return receipt, None
