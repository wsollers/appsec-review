"""Command line: ``python -m appsec_review.reporting render|telemetry|efficacy|model-comparison|suite|exceptions|palette``.

``render`` writes ``report.html`` (format ``html``) or ``report.tex`` plus ``source-date-epoch``
(format ``tex``, the input of the ``tool-report-latex`` image) into ``--out``. It never writes into
the run directory. Exit status: 0 on success, 2 on a usage or input error.

``telemetry`` renders the end-of-review telemetry report: ``--format tex`` writes
``telemetry-report.tex`` into ``--out`` without Docker; ``--format pdf`` writes the receipted report
into ``<run>/data/telemetry/report/``. Exit status: 0 when a report was produced, 1 when it was not,
2 on a usage or input error.

``suite`` renders the 6-artifact interactive Job-Card HTML report suite (metrics/telemetry,
run-over-run trajectory, model & lane effectiveness, performance/parallelization waterfall,
developer action & remediation workbench, and Lean 4 formalization & finding verification
scorecard) plus ``suite-summary.json``. With ``--out``, writes
strictly to ``--out`` and leaves the run directory untouched.

``exceptions`` rewrites a finished run's reports under a private list of accepted risks, as of a given
date, into ``--out``. It starts no job, model or container and never writes into the run directory. Exit
status: 0 on success, 2 on a usage or input error.
"""
from __future__ import annotations

import argparse
from dataclasses import replace
import json
from pathlib import Path
import shutil
import sys
from typing import Sequence

from appsec_review.config.efficacy_report import EfficacyReportSettings, parse_efficacy_report
from appsec_review.config.telemetry_report import TelemetryReportSettings, parse_telemetry_report
from appsec_review.storage import refuse_archived
from .efficacy_finalize import run_efficacy_finalization
from .executive_candidates import CANDIDATE_IDS, render_executive_candidates
from .html import render_html
from .latex import PALETTE, default_template_dir, render_latex
from .loader import Selection, load_document
from .telemetry import build_document, load_inputs
from .telemetry_render import TEX_NAME, render_telemetry_report
from .tokens import Limits, palette_tex


def _parser() -> argparse.ArgumentParser:
    root = argparse.ArgumentParser(prog="python -m appsec_review.reporting", description=__doc__.splitlines()[0])
    commands = root.add_subparsers(dest="command", required=True)
    render = commands.add_parser("render", help="render a run's report")
    render.add_argument("--run", required=True, help="run id (under --runs-dir) or a run directory")
    render.add_argument("--runs-dir", default="runs", help="directory holding run directories (default: runs)")
    render.add_argument("--format", default=None, choices=("html", "tex"),
                        help="report format (required when --candidate is none)")
    render.add_argument("--out", "--output-dir", dest="out", required=True,
                        help="output directory (created)")
    render.add_argument("--candidate", choices=("none", "a", "b", "c", "all"), default="none",
                        help="compact executive report candidate(s) to write (default: none)")
    render.add_argument("--limit", type=int, default=None, help="render only the first N packages")
    render.add_argument("--package", action="append", default=[], help="render only packages whose id starts with or contains this (repeatable)")
    render.add_argument("--max-cells", type=int, default=None, help="interchanges shown per package (default %d)" % Limits().cells_per_package)
    render.add_argument("--template-dir", default=None, help="LaTeX template directory (default: the repository's)")
    telemetry = commands.add_parser(
        "telemetry", help="render a run's end-of-review telemetry report",
        description="tex writes telemetry-report.tex into --out without Docker. pdf renders the report "
                    "with the pinned tool-report-latex image into <run>/data/telemetry/report/ (with "
                    "receipt.json) and, with --out, also copies the produced files there. --format "
                    "defaults to tex when --out is given, otherwise pdf. Settings come from --config, "
                    "else from the run's data/configuration/resolved.json, else the defaults. Exit "
                    "status: 0 when a report was produced (rendered or tex_only), 1 when it was not "
                    "(failed or disabled), 2 on a usage or input error.")
    telemetry.add_argument("--run", required=True, help="run id (under --runs-dir) or a run directory")
    telemetry.add_argument("--runs-dir", default="runs", help="directory holding run directories (default: runs)")
    telemetry.add_argument("--format", choices=("tex", "pdf"), default=None,
                           help="tex or pdf (default: tex with --out, otherwise pdf)")
    telemetry.add_argument("--out", default=None, help="output directory (created); required for tex")
    telemetry.add_argument("--config", default=None, help="appsec-review.toml to take settings from")
    efficacy = commands.add_parser(
        "efficacy",
        help="archive target findings and render Run-over-Run + smoke effectiveness reports",
        description="Archives the completed run under the target's finding-history store and renders "
                    "run-over-run-report.{json,md,tex,pdf}, model-comparison-report.{json,md,tex,pdf}, "
                    "and optional smoke effectiveness outputs. For an exact operator-known smoke repository "
                    "and revision it also writes generated chart PNGs, LaTeX and a receipt under "
                    "<run>/data/efficacy/smoke-benchmark/. With --out, exports produced reports.",
    )
    efficacy.add_argument("--run", required=True, help="run id (under --runs-dir) or a run directory")
    efficacy.add_argument("--runs-dir", default="runs", help="directory holding run directories (default: runs)")
    efficacy.add_argument("--format", choices=("md", "tex", "pdf"), default=None,
                          help="md, tex, or pdf (default: md with --out, otherwise pdf)")
    efficacy.add_argument("--out", default=None, help="optional directory to copy produced artifacts into")
    efficacy.add_argument("--config", default=None, help="appsec-review.toml to take settings from")
    benchmark = commands.add_parser("benchmark", help="retry only the completed run's benchmark; never restart the review")
    benchmark.add_argument("--run", required=True, help="exact application run ID")
    benchmark.add_argument("--runs-dir", default="runs")
    benchmark.add_argument("--config", default=None)
    benchmark.add_argument("--format", choices=("pdf", "tex"), help="defaults to the configured render_pdf flag")
    mc = commands.add_parser(
        "model-comparison",
        help="render a target's Model-vs-Model telemetry, speed, concurrency, and efficacy comparison report",
        description="Compares archived target runs (plus optional --include-live-run directories) grouped by "
                    "(provider, model, reasoning) to contrast per-turn speed, review_teams throttling, "
                    "timeouts/cyber-filter rejections, wall-time decomposition, and confirmed findings.",
    )
    mc.add_argument("--run", default=None, help="completed or live run id (under --runs-dir) or run directory")
    mc.add_argument("--target", default=None, help="normalized target id (inferred from --run when omitted)")
    mc.add_argument("--runs-dir", default="runs", help="directory holding run directories (default: runs)")
    mc.add_argument("--history-dir", default=None, help="override target finding-history directory")
    mc.add_argument(
        "--include-live-run",
        action="append",
        default=[],
        help="include an unarchived/in-progress run id or directory as a live comparison overlay (repeatable; requires --out)",
    )
    mc.add_argument(
        "--format",
        choices=("json", "md", "tex", "pdf"),
        default=None,
        help="json, md, tex, or pdf (default: md with --out or --target-only, otherwise pdf)",
    )
    mc.add_argument("--out", default=None, help="output directory (required when --run is omitted or --include-live-run is used)")
    mc.add_argument("--config", default=None, help="appsec-review.toml to take settings from")
    palette = commands.add_parser("palette", help="print or write the generated LaTeX palette")
    palette.add_argument("--write", action="store_true", help="write it into the template directory")
    palette.add_argument("--template-dir", default=None)
    fsummary = commands.add_parser(
        "findings-summary",
        help="render FINDINGS-SUMMARY.md with resolved severity, CWE, and target source file:line",
    )
    fsummary.add_argument("--run", required=True, help="run id (under --runs-dir) or a run/export directory")
    fsummary.add_argument("--runs-dir", default="runs", help="directory holding run directories (default: runs)")
    fsummary.add_argument("--out", "--output-dir", dest="out", required=True, help="output directory or .md path")
    fsummary.add_argument("--label", default=None, help="optional package label shown in the heading")
    suite = commands.add_parser(
        "suite",
        help="render the 6-artifact interactive Job-Card HTML report suite",
        description="Renders the self-contained interactive HTML report suite (metrics, ror, model, perf, dev, lean) "
                    "plus suite-summary.json. With --out, writes strictly to --out and never mutates the run directory.",
    )
    suite.add_argument("--run", required=True, help="run id (under --runs-dir) or a run directory")
    suite.add_argument("--runs-dir", default="runs", help="directory holding peer run directories (default: runs)")
    suite.add_argument(
        "--compare-run",
        action="append",
        default=[],
        help="additional run id or directory to include in run-over-run/model/perf comparisons (repeatable)",
    )
    suite.add_argument(
        "--out",
        "--output-dir",
        dest="out",
        default=None,
        help="output directory (default: <run>/data/telemetry/reports/; when set, run directory stays read-only)",
    )
    suite.add_argument(
        "--only",
        default=None,
        help="comma-separated subset of artifacts to render: metrics,ror,model,perf,dev,lean (default: all 6)",
    )
    suite.add_argument(
        "--include-inflight",
        action="store_true",
        help="include in-progress peer runs alongside completed peer runs when auto-discovering cohorts",
    )
    exceptions = commands.add_parser(
        "exceptions",
        help="make a finished run's reports again without the rules and findings you list",
        description="Makes the final report, the detailed report and the issue trackers of a finished run again "
                    "without what you list, plus risk-exceptions.json/.md naming what was left out, in --out. No "
                    "review job or model runs and the run directory is only read "
                    "(docs/operations/risk-exceptions.md). Give at least one of --exceptions, --suppress-rule and "
                    "--suppress-finding.",
    )
    exceptions.add_argument("--run", required=True, help="run id (under --runs-dir) or a run directory")
    exceptions.add_argument("--runs-dir", default="runs", help="directory holding run directories (default: runs)")
    exceptions.add_argument("--exceptions", help="TOML file with a [risk_exceptions] table")
    exceptions.add_argument("--suppress-rule", action="append", default=[], metavar="RULE",
                            help="leave out everything this rule reports, e.g. pe.guard_cf (repeatable)")
    exceptions.add_argument("--suppress-finding", action="append", default=[], metavar="ID",
                            help="leave out one finding, by the id shown in a report or tracker (repeatable)")
    exceptions.add_argument("--as-of", help="date (YYYY-MM-DD) on which expiry is decided, for a list with "
                                            "expiry dates (default: the list's evaluation_date, else the run's date)")
    exceptions.add_argument("--out", "--output-dir", dest="out", required=True,
                            help="output directory outside the run (created; must be empty)")
    return root


def _resolve_run(run: str, runs_dir: str) -> Path:
    candidate = Path(run)
    if candidate.is_dir() and ("/" in run or "\\" in run or candidate.joinpath("data").is_dir()):
        return candidate
    return Path(runs_dir) / run


def _write(path: Path, text: str) -> None:
    path.write_bytes(text.encode("utf-8"))


def _telemetry_settings(run_dir: Path, config: str | None) -> tuple[TelemetryReportSettings, Path | None]:
    if config is not None:
        from appsec_review.config import load_config
        loaded = load_config(config)
        return loaded.telemetry_report, loaded.runtime.repository_root
    resolved = run_dir / "data" / "configuration" / "resolved.json"
    if resolved.is_file():
        document = json.loads(resolved.read_bytes())
        reporting = document.get("reporting") if isinstance(document, dict) else None
        return parse_telemetry_report((reporting or {}).get("telemetry_report")), None
    return TelemetryReportSettings(), None


def _telemetry(args: argparse.Namespace, renderer=None) -> int:
    run_dir = _resolve_run(args.run, args.runs_dir)
    if not (run_dir / "data").is_dir():
        print(f"error: {run_dir} is not a run directory (no data/ subdirectory)", file=sys.stderr)
        return 2
    output_format = args.format or ("tex" if args.out else "pdf")
    if output_format == "tex" and not args.out:
        print("error: --format tex needs --out", file=sys.stderr)
        return 2
    out = Path(args.out) if args.out else None
    if output_format == "tex":
        try:
            document = build_document(load_inputs(run_dir))
            tex = render_latex(document, None)
        except (OSError, ValueError) as exc:
            print(f"error: {type(exc).__name__}: {exc}", file=sys.stderr)
            return 2
        out.mkdir(parents=True, exist_ok=True)
        _write(out / TEX_NAME, tex)
        print(json.dumps({"format": "tex", "run_id": document.run_id, "files": [str(out / TEX_NAME)],
                          "named_gaps": len(document.named_gaps)}, sort_keys=True))
        return 0
    try:
        settings, repository_root = _telemetry_settings(run_dir, args.config)
        receipt = (renderer or render_telemetry_report)(run_dir, settings, repository_root=repository_root)
    except (OSError, ValueError) as exc:
        print(f"error: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    files: list[str] = []
    if receipt.report_dir is not None:
        files = [str(receipt.report_dir / name) for name in receipt.record.get("files", ())]
        if out is not None:
            out.mkdir(parents=True, exist_ok=True)
            for name in receipt.record.get("files", ()):
                if (receipt.report_dir / name).is_file():
                    shutil.copyfile(receipt.report_dir / name, out / name)
                    files.append(str(out / name))
    print(json.dumps({"format": "pdf", "run_id": receipt.record.get("run_id", run_dir.name),
                      "status": receipt.status, "report_dir": str(receipt.report_dir) if receipt.report_dir else None,
                      "files": files, "named_gaps": list(receipt.named_gaps)}, sort_keys=True))
    return 0 if receipt.status in {"rendered", "tex_only"} else 1


def _efficacy_settings(
    run_dir: Path,
    runs_dir_arg: str,
    config: str | None,
) -> tuple[EfficacyReportSettings, Path, Path | None]:
    if config is not None:
        from appsec_review.config import load_config

        loaded = load_config(config)
        return loaded.efficacy_report, loaded.runtime.runs_dir, loaded.runtime.repository_root
    resolved = run_dir / "data" / "configuration" / "resolved.json"
    if resolved.is_file():
        document = json.loads(resolved.read_bytes())
        reporting = document.get("reporting") if isinstance(document, dict) else None
        return parse_efficacy_report((reporting or {}).get("efficacy_report")), Path(runs_dir_arg), None
    return EfficacyReportSettings(), Path(runs_dir_arg), None


def _efficacy(args: argparse.Namespace, renderer=None) -> int:
    run_dir = _resolve_run(args.run, args.runs_dir)
    if not (run_dir / "data").is_dir():
        print(f"error: {run_dir} is not a run directory (no data/ subdirectory)", file=sys.stderr)
        return 2
    output_format = args.format or ("md" if args.out else "pdf")
    out = Path(args.out) if args.out else None
    try:
        settings, runs_dir, repository_root = _efficacy_settings(run_dir, args.runs_dir, args.config)
        effective = replace(settings, enabled=True, render_pdf=(output_format == "pdf"))
        result = (renderer or run_efficacy_finalization)(
            run_dir,
            effective,
            runs_dir=runs_dir,
            repository_root=repository_root,
            out_dir=out,
            render_pdf_override=(output_format == "pdf"),
        )
    except (OSError, ValueError) as exc:
        print(f"error: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2

    status = str(result.get("status") or "failed")
    if status == "skipped_incomplete_run":
        print(json.dumps({"format": output_format, "run_id": run_dir.name, "status": status, "files": []}, sort_keys=True))
        return 1

    scan_dirs = [out] if out is not None else [run_dir / "data" / "efficacy", run_dir / "data" / "verification"]
    benchmark_receipt = result.get("smoke_benchmark_receipt")
    if benchmark_receipt is not None:
        scan_dirs.append((out or run_dir / "data" / "efficacy") / "smoke-benchmark")
    files: list[str] = []
    for directory in scan_dirs:
        for candidate in sorted(directory.iterdir()) if directory.is_dir() else ():
            if candidate.is_file():
                files.append(str(candidate))
    print(
        json.dumps(
            {
                "format": output_format,
                "run_id": run_dir.name,
                "target_id": result.get("target_id"),
                "cohort_size": result.get("cohort_size"),
                "status": status,
                "smoke_benchmark": (benchmark_receipt["status"] if benchmark_receipt
                                    else result.get("smoke_benchmark_skip_reason")),
                "files": files,
            },
            sort_keys=True,
        )
    )
    ok_statuses = {"rendered"} if output_format == "pdf" else {"rendered", "latex_only", "tex_only"}
    return 0 if status in ok_statuses and (not benchmark_receipt or benchmark_receipt["status"] in ok_statuses) else 1


def _benchmark(args: argparse.Namespace) -> int:
    from .benchmark_job import finish_benchmark
    from .smoke_effectiveness import REPOSITORY_ROOT
    if Path(args.run).name != args.run or args.run in ("", ".", ".."):
        print("error: benchmark needs an exact application run ID", file=sys.stderr)
        return 2
    try:
        settings, runs, root = _efficacy_settings(Path(args.runs_dir) / args.run, args.runs_dir, args.config)
        root = (root or REPOSITORY_ROOT).resolve()
        run = runs.resolve() / args.run
        receipt, reason = finish_benchmark(
            run, settings, repository_root=root, runs_dir=runs, history_root=(root / settings.history_dir).resolve(),
            guide=(root / settings.smoke_guide_dir).resolve(),
            render_pdf=settings.render_pdf if args.format is None else args.format == "pdf")
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"error: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    print(json.dumps({"run_id": args.run, "status": receipt["status"] if receipt else "skipped",
                      "reason": reason, "named_gaps": receipt["named_gaps"] if receipt else []}))
    return 0 if receipt and receipt["status"] in {"rendered", "latex_only"} else 1


def _model_comparison(args: argparse.Namespace) -> int:
    from appsec_review.observability.findings.target_identity import normalize_target_id, resolve_target_identity
    from .efficacy_finalize import _resolve_dir
    from .model_comparison_report import (
        JSON_NAME as MC_JSON_NAME,
        MD_NAME as MC_MD_NAME,
        PDF_NAME as MC_PDF_NAME,
        RECEIPT_NAME as MC_RECEIPT_NAME,
        TEX_NAME as MC_TEX_NAME,
        build_model_comparison_report,
        write_model_comparison_outputs,
    )
    from .smoke_effectiveness import REPOSITORY_ROOT

    if not args.run and not args.target:
        print("error: model-comparison requires --run or --target", file=sys.stderr)
        return 2

    run_dir: Path | None = None
    if args.run:
        run_dir = _resolve_run(args.run, args.runs_dir)
        if not (run_dir / "data").is_dir():
            print(f"error: {run_dir} is not a run directory (no data/ subdirectory)", file=sys.stderr)
            return 2

    read_only_preview = bool(args.include_live_run) or (run_dir is None)
    if read_only_preview and not args.out:
        print("error: --out is required when --run is omitted or --include-live-run is specified", file=sys.stderr)
        return 2

    try:
        if run_dir is not None:
            settings, runs_dir, repository_root = _efficacy_settings(run_dir, args.runs_dir, args.config)
        elif args.config is not None:
            from appsec_review.config import load_config

            loaded = load_config(args.config)
            settings, runs_dir, repository_root = (
                loaded.efficacy_report,
                loaded.runtime.runs_dir,
                loaded.runtime.repository_root,
            )
        else:
            settings, runs_dir, repository_root = EfficacyReportSettings(), Path(args.runs_dir), None

        repo_root = Path(repository_root or REPOSITORY_ROOT).resolve()
        history_root = (
            Path(args.history_dir).resolve()
            if args.history_dir
            else _resolve_dir(settings.history_dir, repo_root)
        )
        identity = resolve_target_identity(run_dir, repository_root=repo_root) if run_dir is not None else None
        target_id = normalize_target_id(args.target) if args.target else identity.target_id  # type: ignore[union-attr]

        live_roots: list[Path] = []
        for raw_live in args.include_live_run:
            lv = _resolve_run(raw_live, str(runs_dir))
            if not (lv / "data").is_dir():
                print(f"error: {lv} is not a run directory (no data/ subdirectory)", file=sys.stderr)
                return 2
            live_roots.append(lv)

        output_format = args.format or ("md" if (args.out or read_only_preview) else "pdf")
        out = Path(args.out).resolve() if args.out else None

        payload = build_model_comparison_report(
            target_id=target_id,
            history_root=history_root,
            runs_dir=Path(runs_dir).resolve(),
            current_run_id=run_dir.name if run_dir is not None else None,
            current_identity=identity,
            live_run_roots=live_roots,
            persist_telemetry_cache=not read_only_preview,
        )
        anchor_run = run_dir if run_dir is not None else (live_roots[-1] if live_roots else out)
        assert anchor_run is not None
        receipt = write_model_comparison_outputs(
            anchor_run,
            history_root=history_root,
            comparison_payload=payload,
            render_pdf=(output_format == "pdf"),
            timeout_seconds=settings.timeout_seconds,
            max_tex_bytes=settings.max_tex_bytes,
            max_pdf_bytes=settings.max_pdf_bytes,
            repository_root=repo_root,
            out_dir=out,
            write_run_artifacts=not read_only_preview,
            update_history_latest=not read_only_preview,
        )
    except (OSError, ValueError) as exc:
        print(f"error: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2

    target_dir = out if out is not None else (run_dir / "data" / "efficacy")  # type: ignore[operator]
    files = [
        str(target_dir / fname)
        for fname in (MC_JSON_NAME, MC_MD_NAME, MC_TEX_NAME, MC_PDF_NAME, MC_RECEIPT_NAME)
        if (target_dir / fname).is_file()
    ]
    status = str(receipt.get("status") or "failed")
    print(
        json.dumps(
            {
                "format": output_format,
                "target_id": payload["target_id"],
                "cohort_size": payload["cohort_size"],
                "distinct_model_count": payload["distinct_model_count"],
                "status": status,
                "files": files,
            },
            sort_keys=True,
        )
    )
    ok_statuses = {"rendered"} if output_format == "pdf" else {"rendered", "latex_only", "tex_only"}
    return 0 if status in ok_statuses else 1


def _load_candidate_inputs(run_dir: Path) -> tuple[dict, tuple]:
    from .sources import RunReader

    direct_json = run_dir / "final-report.json"
    if direct_json.is_file():
        report = json.loads(direct_json.read_text(encoding="utf-8"))
        if not isinstance(report, dict):
            raise ValueError("final-report.json is not a JSON object")
        return report, ()
    reader = RunReader(run_dir)
    report_pair = reader.final_report()
    if report_pair is None or not isinstance(report_pair[1], dict):
        raise ValueError(f"final-report.json is unavailable under {run_dir}")
    report = report_pair[1]
    dossiers: tuple = ()
    if (report.get("dossiers") or {}).get("items"):
        try:
            from appsec_review.jobs.bound_artifacts import read_bound_json
            from appsec_review.jobs.job_final_report_publication.pdf import bind_dossiers
            gate_ref = (report.get("provenance") or {}).get("gate_document")
            bindings = None
            if isinstance(gate_ref, dict) and gate_ref.get("path") and gate_ref.get("sha256"):
                gate_doc = read_bound_json(run_dir, gate_ref)
                bindings = gate_doc.get("bindings") if isinstance(gate_doc, dict) else None
            dossiers = bind_dossiers(run_dir, report, bindings)
        except Exception:
            dossiers = ()
    return report, dossiers


def _findings_summary(args: argparse.Namespace) -> int:
    from .findings_summary import SUMMARY_FILENAME, build_findings_summary, load_run_findings_context, render_findings_summary_markdown

    run_dir = _resolve_run(args.run, args.runs_dir)
    if not run_dir.is_dir():
        print(f"error: {run_dir} is not a directory", file=sys.stderr)
        return 2
    out_target = Path(args.out)
    if out_target.resolve() == run_dir.resolve() or run_dir.resolve() in out_target.resolve().parents:
        print("error: --out must not write inside the run directory", file=sys.stderr)
        return 2
    try:
        ctx = load_run_findings_context(run_dir)
        summary = build_findings_summary(
            run_id=ctx["run_id"],
            final_report=ctx["final_report"],
            gate=ctx["gate"],
            dossiers=ctx["dossiers"],
            projection=ctx["projection"],
            detailed_report=ctx["detailed_report"],
            label=args.label,
        )
        md_text = render_findings_summary_markdown(summary)
    except (OSError, ValueError) as exc:
        print(f"error: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    dest = out_target if out_target.suffix.lower() == ".md" else (out_target / SUMMARY_FILENAME)
    dest.parent.mkdir(parents=True, exist_ok=True)
    _write(dest, md_text)
    print(json.dumps({
        "run_id": summary["run_id"],
        "counts": summary["counts"],
        "file": str(dest),
    }, sort_keys=True))
    return 0


def _suite(args: argparse.Namespace) -> int:
    from .suite import write_report_suite

    run_dir = _resolve_run(args.run, args.runs_dir)
    if not (run_dir / "data").is_dir():
        print(f"error: {run_dir} is not a run directory (no data/ subdirectory)", file=sys.stderr)
        return 2
    runs_dir = Path(args.runs_dir) if args.runs_dir else None
    compare_paths: list[Path] = []
    for raw_peer in args.compare_run or ():
        peer_dir = _resolve_run(raw_peer, args.runs_dir)
        if not (peer_dir / "data").is_dir():
            print(f"error: --compare-run {peer_dir} is not a run directory (no data/ subdirectory)", file=sys.stderr)
            return 2
        compare_paths.append(peer_dir)
    out = Path(args.out) if args.out else None
    try:
        summary = write_report_suite(
            run_dir,
            out_dir=out,
            runs_dir=runs_dir,
            compare_runs=compare_paths,
            only=args.only,
            include_inflight=bool(args.include_inflight),
        )
    except (OSError, ValueError) as exc:
        print(f"error: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    print(
        json.dumps(
            {
                "run_id": summary["run_id"],
                "peer_run_ids": summary["peer_run_ids"],
                "status": summary["status"],
                "output_dir": summary["output_dir"],
                "selected_keys": summary["selected_keys"],
                "files": summary["files"],
                "named_gaps": len(summary["named_gaps"]),
            },
            sort_keys=True,
        )
    )
    return 0


def _exceptions(args: argparse.Namespace) -> int:
    from .risk_exceptions_filter import filter_run_reports

    run_dir = _resolve_run(args.run, args.runs_dir)
    if not (run_dir / "data").is_dir():
        print(f"error: {run_dir} is not a run directory (no data/ subdirectory)", file=sys.stderr)
        return 2
    try:
        summary = filter_run_reports(
            run_dir, Path(args.out), exceptions_file=Path(args.exceptions) if args.exceptions else None,
            suppress_rules=args.suppress_rule, suppress_findings=args.suppress_finding, as_of=args.as_of)
    except (OSError, ValueError, KeyError, RuntimeError) as exc:
        print(f"error: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(summary, sort_keys=True))
    return 0


def main(argv: Sequence[str] | None = None, *, telemetry_renderer=None, efficacy_renderer=None) -> int:
    parser = _parser()
    args = parser.parse_args(argv)
    try:
        for run in (getattr(args, "run", None), *getattr(args, "include_live_run", ())):
            if run:
                refuse_archived(_resolve_run(run, args.runs_dir))
    except FileNotFoundError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.command == "telemetry":
        return _telemetry(args, telemetry_renderer)
    if args.command == "efficacy":
        return _efficacy(args, efficacy_renderer)
    if args.command == "benchmark":
        return _benchmark(args)
    if args.command == "model-comparison":
        return _model_comparison(args)
    if args.command == "findings-summary":
        return _findings_summary(args)
    if args.command == "suite":
        return _suite(args)
    if args.command == "exceptions":
        return _exceptions(args)
    if args.command == "palette":
        directory = Path(args.template_dir) if args.template_dir else default_template_dir()
        if args.write:
            _write(directory / PALETTE, palette_tex())
            print(f"wrote {directory / PALETTE}")
        else:
            sys.stdout.write(palette_tex())
        return 0
    if args.candidate == "none" and args.format is None:
        print("error: --format is required when --candidate is none", file=sys.stderr)
        return 2
    run_dir = _resolve_run(args.run, args.runs_dir)
    if not (run_dir / "data").is_dir() and not (args.candidate != "none" and (run_dir / "final-report.json").is_file()):
        print(f"error: {run_dir} is not a run directory (no data/ subdirectory)", file=sys.stderr)
        return 2
    limits = Limits()
    if args.max_cells is not None:
        if args.max_cells < 1:
            print("error: --max-cells must be positive", file=sys.stderr)
            return 2
        limits = replace(limits, cells_per_package=args.max_cells)
    try:
        selection = Selection(limit=args.limit, packages=tuple(args.package))
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    files: list[str] = []
    template = Path(args.template_dir) if args.template_dir else None
    run_id_out = run_dir.name
    epoch_out = 0
    named_gaps_out = 0
    if args.format is not None:
        document = load_document(run_dir, limits=limits, selection=selection)
        run_id_out = document.run_id
        epoch_out = document.source_date_epoch
        named_gaps_out = len(document.named_gaps)
        if args.format == "html":
            _write(out / "report.html", render_html(document))
            files.append("report.html")
        else:
            try:
                tex = render_latex(document, template)
            except FileNotFoundError as exc:
                print(f"error: {exc}", file=sys.stderr)
                return 2
            _write(out / "report.tex", tex)
            _write(out / "source-date-epoch", f"{document.source_date_epoch}\n")
            files += ["report.tex", "source-date-epoch"]
    if args.candidate != "none":
        cand_ids = CANDIDATE_IDS if args.candidate == "all" else (args.candidate,)
        try:
            report_doc, dossiers = _load_candidate_inputs(run_dir)
            rendered_cands = render_executive_candidates(
                report_doc,
                dossiers=dossiers,
                candidate_ids=cand_ids,
                source_date_epoch=0,
                template_dir=template,
            )
        except (OSError, ValueError, FileNotFoundError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        for cid in cand_ids:
            item = rendered_cands[cid]
            run_id_out = item.document.run_id
            named_gaps_out = len(item.document.named_gaps)
            stem = f"executive-report-candidate-{cid}"
            _write(out / f"{stem}.md", item.markdown)
            _write(out / f"{stem}.html", item.html)
            _write(out / f"{stem}.tex", item.latex)
            files += [f"{stem}.md", f"{stem}.html", f"{stem}.tex"]
    print(json.dumps({"format": args.format or f"candidate:{args.candidate}", "run_id": run_id_out, "files": files,
                      "source_date_epoch": epoch_out, "named_gaps": named_gaps_out},
                     sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
