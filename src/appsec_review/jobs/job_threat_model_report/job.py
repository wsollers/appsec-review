"""``job_threat_model_report``: visual STRIDE threat model report in JSON, Markdown, HTML, and LaTeX/PDF.

Units:
- ``load.accepted_inputs`` verifies the accepted ``job_threat_model_generation`` handoff and its
  system + per-piece DFD, threat-model, evidence, result, and SVG artifacts via
  ``accepted_upstream`` under ``validation_scope``.
- ``report.assemble`` builds the schema-validated ``threat-model-report.json`` pairing the overall
  system DFD and each functional-piece DFD with structured 4-column STRIDE candidate issue tables.
- ``report.render`` writes standalone SVG files under ``diagrams/`` plus deterministic
  ``threat-model-report.md`` and self-contained ``threat-model-report.html``.
- ``report.render_pdf`` renders ``threat-model-report.tex`` (vector TikZ DFD diagrams + paginated
  STRIDE tables) and compiles ``threat-model-report.pdf`` through ``appsec-review/tool-report-latex:1.0.0``.
- ``acceptance.publish_handoff`` re-verifies all output digests and publishes the schema-validated
  handoff with ``strict_gaps=True``.
"""
from __future__ import annotations

from dataclasses import replace
import hashlib
import json
from pathlib import Path
import shutil
import time
from types import MappingProxyType
from typing import Any, Callable, Mapping

from jsonschema import Draft202012Validator

from appsec_review.container_runtime.catalog import load_catalog
from appsec_review.container_runtime.executor import ContainerExecutor, ExecutionRequest, Mount
from appsec_review.interchange import GapCode, ProducerStatus, producer_gap
from appsec_review.jobs.bound_artifacts import artifact_ref, read_bound, read_bound_json
from appsec_review.jobs.engineering_contracts import (
    THREAT_MODEL_REPORT_HANDOFF_SCHEMA,
    THREAT_MODEL_REPORT_SCHEMA,
)
from appsec_review.reporting.detailed_finding_report import assert_no_redaction_markers
from appsec_review.reporting.dossier_render import TOOL_ID
from appsec_review.reporting.executive_latex import template_identity
from appsec_review.reporting.executive_report import RENDERER as RECEIPT_RENDERER
from appsec_review.reporting.threat_model_report import (
    BuiltThreatModelReport,
    PieceReportView,
    build_threat_model_report,
    piece_slug,
    render_threat_model_html,
    render_threat_model_latex,
    render_threat_model_markdown,
    write_threat_model_diagram_files,
)
from appsec_review.indexing.store import accepted_handoff
from appsec_review.jobs.artifacts import (
    GENERATED_DFD,
    GENERATED_MODEL_EVIDENCE,
    GENERATED_MODEL_VIEWS,
    GENERATED_THREAT_MODEL,
    THREAT_MODEL_DOCUMENTS,
    THREAT_MODEL_REPORTS,
)
from appsec_review.review.models import IntegrityError
from appsec_review.review.secret_redaction import redact_message_for_people
from appsec_review.runtime import DispatchClass, Job, TargetAccess, Unit, UnitContext, UnitExecutor
from appsec_review.storage import atomic_bytes, atomic_json, canonical_json, platform_file_sha256
from appsec_review.storage.shared import safe_path
from appsec_review.storage.validation import validation_scope
from appsec_review.threat_model.contract import (
    Limits,
    RESULT_SCHEMA as THREAT_MODEL_HANDOFF_SCHEMA,
    THREAT_MODEL_SCHEMA,
)
from appsec_review.threat_model.svg import render_svg_views
from appsec_review.threat_model.validate import validate_documents

from .contracts import PDF_RECEIPT_SCHEMA_SHA256, THREAT_MODEL_REPORT_SCHEMA_SHA256
from .settings import ThreatModelReportSettings

PRODUCES = (THREAT_MODEL_REPORTS,)
CONSUMES = (
    GENERATED_DFD,
    GENERATED_THREAT_MODEL,
    GENERATED_MODEL_EVIDENCE,
    GENERATED_MODEL_VIEWS,
    THREAT_MODEL_DOCUMENTS,
)
SCHEDULE_AFTER = ("job_threat_model_generation",)

JOB_ID = "job_threat_model_report"
NAME = "threat_model_report"
UPSTREAM_JOB = "job_threat_model_generation"
SCHEMA_ROOT = Path("docs") / "schemas" / "threat-model-report" / "v2"
PDF_RECEIPT_SCHEMA_ROOT = Path("docs") / "schemas" / "final-report"

TOPOLOGY = {
    "load": ("accepted_inputs",),
    "report": ("assemble", "render", "render_pdf"),
    "acceptance": ("publish_handoff",),
}

VERIFIED_INPUTS_JSON = "verified-inputs.json"
REPORT_JSON = "threat-model-report.json"
REPORT_MARKDOWN = "threat-model-report.md"
REPORT_HTML = "threat-model-report.html"
TEX_NAME = "threat-model-report.tex"
PDF_NAME = "threat-model-report.pdf"
RECEIPT_NAME = "receipt.json"
PDF_RECEIPT_SCHEMA_NAME = "final-report-pdf-receipt"

ExecutorFactory = Callable[..., ContainerExecutor]

PDF_REASONS = {
    "rendered": (
        "Rendered deterministically from threat-model-report.json and verified DFD/STRIDE "
        "artifacts through the pinned tool-report-latex image (SOURCE_DATE_EPOCH 0)."
    ),
    "not_rendered": (
        "PDF rendering is disabled by policy (render_pdf = false); the LaTeX source is retained "
        "and no PDF is produced."
    ),
    "render_failed": (
        "The renderer did not produce a valid PDF; the LaTeX source and renderer logs are retained."
    ),
}

_VALIDATOR_CACHE: dict[tuple[str, str], Draft202012Validator] = {}


def _settings(unit: UnitContext) -> ThreatModelReportSettings:
    raw = unit.job.config.settings
    if not raw:
        return ThreatModelReportSettings.defaults()
    return ThreatModelReportSettings.from_mapping(raw)


def _validate(context: Any, _result: Any = None) -> None:
    if tuple(context.config.steps) != tuple(TOPOLOGY):
        raise ValueError("threat model report topology does not match configuration")
    for step, tasks in TOPOLOGY.items():
        if tuple(context.config.step(step).tasks) != tasks:
            raise ValueError(f"threat model report task configuration mismatch: {step}")
    raw = context.config.settings
    if not isinstance(raw, Mapping):
        ThreatModelReportSettings.from_mapping(raw)
    elif raw:
        parsed = ThreatModelReportSettings.from_mapping(raw)
        if not parsed.enabled:
            raise ValueError("job_threat_model_report is disabled in configuration")


def _validator(repo_root: Path, filename: str) -> Draft202012Validator:
    expected = THREAT_MODEL_REPORT_SCHEMA_SHA256[filename]
    schema_path = repo_root / SCHEMA_ROOT / filename
    try:
        raw = schema_path.read_bytes()
    except OSError as exc:
        raise IntegrityError(f"threat model report schema unavailable: {filename}") from exc
    actual = hashlib.sha256(raw).hexdigest()
    if actual != expected:
        raise IntegrityError(f"threat model report schema digest mismatch: {filename}")
    key = (str(schema_path), actual)
    cached = _VALIDATOR_CACHE.get(key)
    if cached is None:
        cached = Draft202012Validator(json.loads(raw.decode("utf-8")))
        _VALIDATOR_CACHE[key] = cached
    return cached


def _check_report_schema(repo_root: Path, filename: str, payload: Mapping[str, Any]) -> None:
    errors = sorted(
        _validator(repo_root, filename).iter_errors(payload),
        key=lambda err: [str(part) for part in err.absolute_path],
    )
    if errors:
        first = errors[0]
        where = ".".join(str(part) for part in first.absolute_path) or "<root>"
        raise IntegrityError(f"{filename} validation failed at {where}: {first.message}")


def _receipt_schemas(repo_root: Path) -> Any:
    from appsec_review.jobs.job_inference_security_review.schemas import SchemaSet

    schema_dir = repo_root / PDF_RECEIPT_SCHEMA_ROOT
    for filename, expected in PDF_RECEIPT_SCHEMA_SHA256.items():
        path = schema_dir / filename
        if not path.is_file():
            raise IntegrityError(f"receipt schema unavailable: {filename}")
        if hashlib.sha256(path.read_bytes()).hexdigest() != expected:
            raise IntegrityError(f"receipt schema digest mismatch: {filename}")
    return SchemaSet(schema_dir)


def _check_receipt_schema(schemas: Any, payload: Mapping[str, Any]) -> None:
    errors = schemas.errors(PDF_RECEIPT_SCHEMA_NAME, payload)
    if errors:
        raise IntegrityError(f"{PDF_RECEIPT_SCHEMA_NAME} schema validation failed: {errors[0]}")


def _gap_ref(run_root: Path, ref: Mapping[str, Any]) -> dict[str, Any]:
    path = safe_path(run_root, str(ref["path"]))
    return {
        "path": str(ref["path"]),
        "sha256": str(ref["sha256"]),
        "size_bytes": path.stat().st_size,
    }


def _bind_published_ref(
    published_artifacts: Mapping[str, Any],
    handoff_artifacts: Mapping[str, Mapping[str, Any]],
    logical_key: str,
    *,
    required: bool = True,
) -> dict[str, str] | None:
    raw = published_artifacts.get(logical_key)
    if raw is None:
        if required:
            raise IntegrityError(
                f"job_threat_model_generation handoff is missing required artifact {logical_key!r}"
            )
        return None
    if not isinstance(raw, Mapping) or not raw.get("path") or not raw.get("sha256"):
        raise IntegrityError(f"invalid artifact reference for {logical_key!r}")
    path = str(raw["path"])
    sha = str(raw["sha256"])
    envelope_entry = handoff_artifacts.get(path)
    if envelope_entry is None or str(envelope_entry.get("sha256") or "") != sha:
        raise IntegrityError(
            f"artifact {logical_key!r} ({path}) disagrees with job_threat_model_generation handoff envelope"
        )
    return {"path": path, "sha256": sha}


def _read_declared_model(run_root: Path, ref: Mapping[str, Any]) -> dict[str, Any]:
    document = read_bound_json(run_root, ref)
    if not isinstance(document, dict) or document.get("schema") != THREAT_MODEL_SCHEMA:
        raise IntegrityError(f"generated threat model bytes do not match declared input {THREAT_MODEL_SCHEMA}")
    return document


def _load_verified_upstream(
    run_root: Path,
    *,
    expected_handoff_sha256: str | None = None,
) -> dict[str, Any]:
    with validation_scope(run_root):
        tm_up = accepted_handoff(run_root, UPSTREAM_JOB)
        if tm_up is None:
            raise IntegrityError(f"required upstream {UPSTREAM_JOB} has no completed publication")
        if expected_handoff_sha256 is not None and tm_up.sha256 != expected_handoff_sha256:
            raise IntegrityError(
                "accepted job_threat_model_generation handoff disagrees with claimed upstream_handoffs pin"
            )
        if tm_up.handoff.get("run_id") != run_root.name or tm_up.handoff.get("job_id") != UPSTREAM_JOB:
            raise IntegrityError("accepted threat-model handoff identity does not match this run")

        resolved_root = run_root.resolve()
        envelope_artifacts: dict[str, Mapping[str, Any]] = {}
        for entry in (tm_up.handoff.get("artifacts") or ()):
            if not isinstance(entry, Mapping) or not entry.get("path"):
                continue
            raw_p = str(entry["path"])
            envelope_artifacts[raw_p] = entry
            try:
                canon_p = safe_path(run_root, raw_p).relative_to(resolved_root).as_posix()
                envelope_artifacts.setdefault(canon_p, entry)
            except (OSError, ValueError):
                pass

        published = (tm_up.handoff.get("outputs") or {}).get("publication.publish_handoff")
        if published is not None or tm_up.handoff.get("schema") is not None:
            if (
                not isinstance(published, Mapping)
                or published.get("schema") != THREAT_MODEL_HANDOFF_SCHEMA
                or not isinstance(published.get("artifact"), Mapping)
            ):
                raise IntegrityError(
                    "accepted job_threat_model_generation handoff does not publish a supported document bundle"
                )
            raw_res_ref = published["artifact"]
        else:
            raw_res_ref = next(
                (
                    entry for entry in (tm_up.handoff.get("artifacts") or ())
                    if isinstance(entry, Mapping)
                    and "/pieces/" not in str(entry.get("path", ""))
                    and Path(str(entry.get("path", ""))).name == "result.json"
                ),
                None,
            )
            if not isinstance(raw_res_ref, Mapping):
                raise IntegrityError(
                    "accepted job_threat_model_generation handoff does not publish a supported document bundle"
                )
        res_path = str(raw_res_ref.get("path") or "")
        res_sha = str(raw_res_ref.get("sha256") or "")
        if not res_path or len(res_sha) != 64:
            raise IntegrityError("invalid upstream result.json reference in job_threat_model_generation handoff")
        env_res = envelope_artifacts.get(res_path)
        if env_res is None or str(env_res.get("sha256") or "") != res_sha:
            raise IntegrityError("result.json disagrees with job_threat_model_generation handoff envelope")
        res_ref = {"path": res_path, "sha256": res_sha}

        res_doc = read_bound_json(run_root, res_ref)
        if res_doc.get("schema") != THREAT_MODEL_HANDOFF_SCHEMA:
            raise IntegrityError(
                "accepted job_threat_model_generation handoff does not publish a supported document bundle"
            )
        pub_artifacts = res_doc.get("artifacts")
        if not isinstance(pub_artifacts, Mapping):
            raise IntegrityError("job_threat_model_generation result.json lacks an artifacts mapping")

        dfd_ref = _bind_published_ref(pub_artifacts, envelope_artifacts, "dfd.json")
        tm_ref = _bind_published_ref(pub_artifacts, envelope_artifacts, "threat-model.json")
        ev_ref = _bind_published_ref(pub_artifacts, envelope_artifacts, "evidence.json")
        assert dfd_ref and tm_ref and ev_ref

        svg_ref = _bind_published_ref(
            pub_artifacts, envelope_artifacts, "views/threat-model.svg", required=False
        ) or _bind_published_ref(
            pub_artifacts, envelope_artifacts, "views/dfd.svg", required=False
        )

        dfd_doc = read_bound_json(run_root, dfd_ref)
        tm_doc = _read_declared_model(run_root, tm_ref)
        ev_doc = read_bound_json(run_root, ev_ref)
        try:
            validate_documents(dfd_doc, tm_doc, ev_doc, res_doc)
        except ValueError as exc:
            raise IntegrityError(f"upstream system threat-model bundle failed validation: {exc}") from exc

        if svg_ref is not None:
            read_bound(run_root, svg_ref)

        piece_bindings: list[dict[str, Any]] = []
        used_slugs: set[str] = set()
        raw_pieces = sorted(
            (p for p in (tm_doc.get("pieces") or ()) if isinstance(p, Mapping) and p.get("id")),
            key=lambda p: str(p["id"]),
        )
        for piece in raw_pieces:
            pid = str(piece["id"])
            slug = piece_slug(piece, used_slugs)
            p_dfd = _bind_published_ref(
                pub_artifacts, envelope_artifacts, f"pieces/{slug}/dfd.json", required=False
            )
            p_tm = _bind_published_ref(
                pub_artifacts, envelope_artifacts, f"pieces/{slug}/threat-model.json", required=False
            )
            p_ev = _bind_published_ref(
                pub_artifacts, envelope_artifacts, f"pieces/{slug}/evidence.json", required=False
            )
            p_res = _bind_published_ref(
                pub_artifacts, envelope_artifacts, f"pieces/{slug}/result.json", required=False
            )
            p_svg = _bind_published_ref(
                pub_artifacts, envelope_artifacts, f"views/pieces/{slug}.svg", required=False
            )
            if p_dfd and p_tm and p_ev and p_res:
                p_dfd_doc = read_bound_json(run_root, p_dfd)
                p_tm_doc = _read_declared_model(run_root, p_tm)
                p_ev_doc = read_bound_json(run_root, p_ev)
                p_res_doc = read_bound_json(run_root, p_res)
                try:
                    validate_documents(p_dfd_doc, p_tm_doc, p_ev_doc, p_res_doc)
                except ValueError as exc:
                    raise IntegrityError(
                        f"upstream piece bundle {slug!r} failed validation: {exc}"
                    ) from exc
                if p_svg is not None:
                    read_bound(run_root, p_svg)
                piece_bindings.append(
                    {
                        "piece_id": pid,
                        "slug": slug,
                        "name": str(piece.get("name") or slug),
                        "kind": str(piece.get("kind") or "subsystem"),
                        "summary": str(piece.get("summary") or ""),
                        "dfd": p_dfd,
                        "threat_model": p_tm,
                        "evidence": p_ev,
                        "result": p_res,
                        "svg": p_svg,
                    }
                )

    upstream_status = str(
        tm_up.handoff.get("terminal_status")
        or tm_up.handoff.get("completion_status")
        or "SUCCEEDED"
    )
    origin_snap = (
        res_doc.get("origin", {}).get("target_snapshot")
        if isinstance(res_doc.get("origin"), Mapping)
        else None
    )
    target_snap = str(
        tm_up.handoff.get("target_snapshot")
        or origin_snap
        or tm_up.handoff.get("source_fingerprint")
        or "none"
    )
    return {
        "threat_model_handoff": {"path": tm_up.path, "sha256": tm_up.sha256},
        "upstream_handoffs": {UPSTREAM_JOB: tm_up.sha256},
        "upstream_attempt_id": str(tm_up.handoff.get("attempt_id") or ""),
        "upstream_terminal_status": upstream_status,
        "target_snapshot_id": target_snap,
        "upstream_gap_count": len(res_doc.get("gaps") or ()),
        "system": {
            "dfd": dfd_ref,
            "threat_model": tm_ref,
            "evidence": ev_ref,
            "result": res_ref,
            "svg": svg_ref,
        },
        "pieces": piece_bindings,
    }


def _reconstruct_built_report(
    run_root: Path,
    loaded: Mapping[str, Any],
    settings: ThreatModelReportSettings,
) -> BuiltThreatModelReport:
    sys_refs = loaded["system"]
    sys_dfd = read_bound_json(run_root, sys_refs["dfd"])
    sys_tm = read_bound_json(run_root, sys_refs["threat_model"])
    sys_ev = read_bound_json(run_root, sys_refs["evidence"])
    sys_res = read_bound_json(run_root, sys_refs["result"])
    rendered_svgs: Mapping[str, str] | None = None
    if sys_refs.get("svg") is not None:
        sys_svg = read_bound(run_root, sys_refs["svg"]).decode("utf-8")
    else:
        rendered_svgs, _ = render_svg_views(sys_dfd, sys_tm, Limits(), unit_id="report.render")
        sys_svg = rendered_svgs.get("threat-model.svg") or rendered_svgs.get("dfd.svg") or ""

    piece_views: list[PieceReportView] = []
    if settings.include_pieces:
        for p_entry in loaded.get("pieces") or ():
            slug = str(p_entry["slug"])
            p_dfd = read_bound_json(run_root, p_entry["dfd"])
            p_tm = read_bound_json(run_root, p_entry["threat_model"])
            p_ev = read_bound_json(run_root, p_entry["evidence"])
            if p_entry.get("svg") is not None:
                p_svg = read_bound(run_root, p_entry["svg"]).decode("utf-8")
            else:
                if rendered_svgs is None:
                    rendered_svgs, _ = render_svg_views(sys_dfd, sys_tm, Limits(), unit_id="report.render")
                p_svg = rendered_svgs.get(f"pieces/{slug}.svg") or ""
                if not p_svg:
                    piece_svgs, _ = render_svg_views(p_dfd, p_tm, Limits(), unit_id="report.render")
                    p_svg = piece_svgs.get("threat-model.svg") or piece_svgs.get("dfd.svg") or ""
            piece_views.append(
                PieceReportView(
                    piece_id=str(p_entry["piece_id"]),
                    slug=slug,
                    name=str(p_entry["name"]),
                    kind=str(p_entry["kind"]),
                    summary=str(p_entry["summary"]),
                    dfd=p_dfd,
                    threat_model=p_tm,
                    evidence=p_ev,
                    svg=p_svg,
                )
            )

    return build_threat_model_report(
        run_id=run_root.name,
        target_snapshot_id=str(loaded["target_snapshot_id"]),
        upstream_handoff={
            "job_id": UPSTREAM_JOB,
            "attempt_id": str(loaded["upstream_attempt_id"]),
            "handoff_sha256": str(loaded["threat_model_handoff"]["sha256"]),
            "terminal_status": str(loaded["upstream_terminal_status"]),
        },
        system_dfd=sys_dfd,
        system_threat_model=sys_tm,
        system_evidence=sys_ev,
        system_result=sys_res,
        system_svg=sys_svg,
        pieces=piece_views,
        max_threats_per_section=settings.max_threats_per_section,
        table_page_rows=settings.table_page_rows,
        include_pieces=settings.include_pieces,
        include_roles_and_assumptions=settings.include_roles_and_assumptions,
        include_boundary_controls=settings.include_boundary_controls,
        gaps_path=str(sys_refs["result"]["path"]),
        model_path=str(sys_refs["threat_model"]["path"]),
    )


def _retain_execution(root: Path, output: Path, result: Any, limit: int) -> dict[str, str] | None:
    execution_path = root / result.receipt_path
    if not execution_path.is_file():
        return None
    execution = json.loads(execution_path.read_bytes())
    for key in ("stdout_path", "stderr_path"):
        stream = root / execution[key]
        if stream.is_file() and not stream.is_symlink() and stream.stat().st_size <= limit:
            destination = output / ("container-" + key.removesuffix("_path") + ".bin")
            atomic_bytes(destination, stream.read_bytes())
            execution[key] = destination.relative_to(root).as_posix()
    retained = output / "container-execution.json"
    atomic_json(retained, execution)
    return artifact_ref(root, retained)


def _render_threat_model_pdf(
    run_root: Path,
    output_dir: Path,
    built: BuiltThreatModelReport,
    *,
    report_ref: Mapping[str, str],
    settings: ThreatModelReportSettings,
    repository_root: Path,
    executor_factory: ExecutorFactory = ContainerExecutor,
) -> dict[str, Any]:
    from appsec_review.jobs.job_final_report_publication.pdf import (
        RECEIPT_SCHEMA,
        RETAINED_LOGS,
        SOURCE_DATE_EPOCH,
        template_dir,
        valid_pdf,
    )

    root = Path(run_root).resolve()
    output = Path(output_dir).resolve()
    if root not in output.parents:
        raise IntegrityError("threat model report PDF output must be run-owned")
    output.mkdir(parents=True, exist_ok=True)
    if any((output / name).exists() for name in (TEX_NAME, PDF_NAME, RECEIPT_NAME)):
        raise IntegrityError("threat model report PDF output directory is not fresh")

    template = template_dir(repository_root)
    identity = template_identity(template)
    tex_str = render_threat_model_latex(built.document, template_dir=template)
    if tex_str != render_threat_model_latex(built.document, template_dir=template):
        raise IntegrityError("threat model report LaTeX rendering is not deterministic")
    assert_no_redaction_markers(tex_str, artifact_name=TEX_NAME)
    tex_bytes = tex_str.encode("utf-8")
    if len(tex_bytes) > settings.max_pdf_bytes:
        raise IntegrityError("threat model report LaTeX exceeds max_pdf_bytes")

    atomic_bytes(output / TEX_NAME, tex_bytes)
    files: dict[str, Any] = {"latex": artifact_ref(root, output / TEX_NAME), "pdf": None}
    gaps: list[str] = []
    tool_identity: dict[str, Any] = {
        "id": TOOL_ID,
        "tag": settings.image_tag,
        "image_id": settings.image_id,
    }
    execution_ref = None
    pdf_sha256 = None

    if not settings.render_pdf:
        status = "not_rendered"
        gaps.append("threat_model_report_pdf_disabled_by_policy")
    else:
        status = "render_failed"
        inputs, scratch = output / "input", output / "scratch"
        inputs.mkdir()
        scratch.mkdir()
        atomic_bytes(inputs / "report.tex", tex_bytes)
        atomic_bytes(inputs / "source-date-epoch", f"{SOURCE_DATE_EPOCH}\n".encode())
        try:
            catalog = load_catalog(repository_root)
            tool = replace(
                catalog.tool(TOOL_ID),
                tag=settings.image_tag,
                expected_image_id=settings.image_id,
                timeout_seconds=settings.render_timeout_seconds,
            )
            catalog = replace(catalog, tools=MappingProxyType({**catalog.tools, TOOL_ID: tool}))
            tool_identity.update(
                version=tool.version,
                manifest_sha256=platform_file_sha256(tool.manifest_path),
                runtime_policy_sha256=platform_file_sha256(catalog.runtime_policy),
            )
            result = executor_factory(catalog, root).execute(
                ExecutionRequest(
                    tool_id=TOOL_ID,
                    argv=(tool.executable,),
                    target_root=inputs,
                    scratch_root=scratch,
                    extra_mounts=(Mount(template, "/template"), Mount(inputs, "/input")),
                    environment={"SOURCE_DATE_EPOCH": str(SOURCE_DATE_EPOCH)},
                    working_directory="/scratch",
                    file_size_limit_bytes=settings.max_pdf_bytes,
                )
            )
            execution_ref = _retain_execution(root, output, result, settings.max_pdf_bytes)
            for name in RETAINED_LOGS:
                source = scratch / name
                if source.is_file() and not source.is_symlink() and source.stat().st_size <= settings.max_pdf_bytes:
                    atomic_bytes(output / name, source.read_bytes())
            pdf_file = scratch / "report.pdf"
            data = b""
            if (
                result.exit_code == 0
                and not result.timed_out
                and not result.oom_killed
                and not result.file_size_limit_reached
                and pdf_file.is_file()
                and not pdf_file.is_symlink()
                and pdf_file.stat().st_size <= settings.max_pdf_bytes
            ):
                data = pdf_file.read_bytes()
            if valid_pdf(data, settings.max_pdf_bytes):
                atomic_bytes(output / PDF_NAME, data)
                files["pdf"] = artifact_ref(root, output / PDF_NAME)
                pdf_sha256 = files["pdf"]["sha256"]
                status = "rendered"
            else:
                gaps.append(
                    f"threat_model_report_pdf_render_failed: {result.terminal_status}, exit={result.exit_code}"
                )
        except ValueError as exc:
            raise IntegrityError(
                f"threat model report renderer configuration or image integrity failure: {exc}"
            ) from exc
        except (OSError, RuntimeError) as exc:
            gaps.append(
                "threat_model_report_pdf_renderer_unavailable: "
                + type(exc).__name__
                + ": "
                + (redact_message_for_people(str(exc), bound=240) or "No diagnostic supplied.").replace("<redacted:", "[redacted:")
            )
        finally:
            shutil.rmtree(inputs, ignore_errors=True)
            shutil.rmtree(scratch, ignore_errors=True)

    if template_identity(template) != identity:
        raise IntegrityError("report template changed during rendering")

    receipt = {
        "schema": RECEIPT_SCHEMA,
        "run_id": str(built.payload["run_id"]),
        "status": status,
        "reason": PDF_REASONS[status],
        "renderer": RECEIPT_RENDERER,
        "report": {"path": str(report_ref["path"]), "sha256": str(report_ref["sha256"])},
        "files": files,
        "tex_sha256": hashlib.sha256(tex_bytes).hexdigest(),
        "pdf_sha256": pdf_sha256,
        "source_date_epoch": SOURCE_DATE_EPOCH,
        "template": identity,
        "tool": tool_identity,
        "settings_sha256": settings.settings_sha256(),
        "execution": execution_ref,
        "dossiers": {
            "certified": 0,
            "read": 0,
            "unavailable": [],
        },
        "named_gaps": sorted(set(gaps)),
        "policy": {
            "network": "none",
            "shell_escape": False,
            "input_read_only": True,
            "template_read_only": True,
            "source_excerpts": "not_included",
            "generated_code_execution": "not_performed_by_policy",
        },
    }
    atomic_bytes(output / RECEIPT_NAME, canonical_json(receipt))
    return {
        "status": status,
        "reason": PDF_REASONS[status],
        "files": {**files, "receipt": artifact_ref(root, output / RECEIPT_NAME)},
        "tex_sha256": receipt["tex_sha256"],
        "pdf_sha256": pdf_sha256,
        "gaps": receipt["named_gaps"],
    }


def _pdf_record(receipt: Mapping[str, Any], files: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "state": receipt["status"],
        "reason": receipt["reason"],
        "file": files["pdf"],
        "sha256": receipt["pdf_sha256"],
        "latex": files["latex"],
        "receipt": files["receipt"],
    }


def build_job(
    *,
    repository_root: Path | None = None,
    executor_factory: ExecutorFactory = ContainerExecutor,
) -> Job:
    """Construct the ``job_threat_model_report`` review-graph producer."""

    def _root(unit: UnitContext) -> Path:
        return Path(repository_root or unit.job.repository_root).resolve()

    def load_inputs(unit: UnitContext) -> Mapping[str, Any]:
        run_root = unit.job.run_root
        upstream_handoffs = getattr(unit.job, "upstream_handoffs", None) or {}
        verified = _load_verified_upstream(
            run_root,
            expected_handoff_sha256=upstream_handoffs.get(UPSTREAM_JOB),
        )

        load_gaps: list[dict[str, Any]] = []
        if verified["upstream_terminal_status"] != ProducerStatus.SUCCEEDED.value or verified["upstream_gap_count"] > 0:
            load_gaps.append(
                producer_gap(
                    GapCode.PRODUCER_REPORTED_GAP,
                    f"job_threat_model_generation reported {verified['upstream_gap_count']} gap(s) "
                    f"(status={verified['upstream_terminal_status']}).",
                    scope_id=UPSTREAM_JOB,
                    retryable=False,
                    evidence_refs=[_gap_ref(run_root, verified["system"]["result"])],
                )
            )

        manifest_path = unit.job.output_file(THREAT_MODEL_REPORTS, VERIFIED_INPUTS_JSON)
        atomic_json(manifest_path, verified)
        return {
            **verified,
            "artifact": artifact_ref(run_root, manifest_path),
            "gaps": load_gaps,
            "terminal_status": (
                ProducerStatus.COMPLETED_WITH_GAPS.value
                if load_gaps
                else ProducerStatus.SUCCEEDED.value
            ),
        }

    def assemble(unit: UnitContext) -> Mapping[str, Any]:
        started = time.monotonic()
        run_root = unit.job.run_root
        repo_root = _root(unit)
        settings = _settings(unit)
        loaded = unit.output("load.accepted_inputs")

        built = _reconstruct_built_report(run_root, loaded, settings)
        _check_report_schema(repo_root, "threat-model-report.schema.json", built.payload)
        report_bytes = canonical_json(built.payload)
        assert_no_redaction_markers(report_bytes.decode("utf-8"), artifact_name=REPORT_JSON)

        out_path = unit.job.output_file(THREAT_MODEL_REPORTS, REPORT_JSON)
        atomic_bytes(out_path, report_bytes)

        assemble_gaps: list[dict[str, Any]] = []
        sys_trunc = int(built.payload["system"]["truncated_threats"])
        if sys_trunc > 0:
            assemble_gaps.append(
                producer_gap(
                    GapCode.TRUNCATED,
                    f"System threat table omitted {sys_trunc} row(s) exceeding "
                    f"max_threats_per_section={settings.max_threats_per_section}.",
                    scope_id="system.max_threats_per_section",
                    retryable=False,
                )
            )
        for piece_sec in built.payload["pieces"]:
            p_trunc = int(piece_sec["truncated_threats"])
            if p_trunc > 0:
                assemble_gaps.append(
                    producer_gap(
                        GapCode.TRUNCATED,
                        f"Piece {piece_sec['slug']!r} threat table omitted {p_trunc} row(s) exceeding "
                        f"max_threats_per_section={settings.max_threats_per_section}.",
                        scope_id=f"piece.{piece_sec['slug']}.max_threats_per_section",
                        retryable=False,
                    )
                )

        counts = dict(built.payload["counts"])
        unit.job.events.write(
            "THREAT_MODEL_REPORT_ASSEMBLED",
            unit_id=unit.unit_id,
            counts=counts,
            duration_ms=max(0, round((time.monotonic() - started) * 1000)),
        )
        return {
            "artifact": artifact_ref(run_root, out_path),
            "counts": counts,
            "settings": settings.identity(),
            "gaps": assemble_gaps,
            "terminal_status": (
                ProducerStatus.COMPLETED_WITH_GAPS.value
                if assemble_gaps
                else ProducerStatus.SUCCEEDED.value
            ),
        }

    def render(unit: UnitContext) -> Mapping[str, Any]:
        run_root = unit.job.run_root
        repo_root = _root(unit)
        settings = _settings(unit)
        loaded = unit.output("load.accepted_inputs")
        assembled = unit.output("report.assemble")

        report_on_disk = read_bound_json(run_root, assembled["artifact"])
        _check_report_schema(repo_root, "threat-model-report.schema.json", report_on_disk)

        built = _reconstruct_built_report(run_root, loaded, settings)
        if canonical_json(built.payload) != canonical_json(report_on_disk):
            raise IntegrityError("threat-model-report.json disagrees with reconstructed report payload")

        reports_dir = unit.job.output_dir(THREAT_MODEL_REPORTS)
        written_diagrams = write_threat_model_diagram_files(reports_dir, built.diagrams)
        diagram_refs: list[dict[str, Any]] = []
        for item in written_diagrams:
            svg_file = reports_dir / str(item["path"])
            assert_no_redaction_markers(
                svg_file.read_text(encoding="utf-8"),
                artifact_name=svg_file.name,
            )
            diagram_refs.append(artifact_ref(run_root, svg_file))

        md_text = render_threat_model_markdown(built.payload)
        if md_text != render_threat_model_markdown(built.payload):
            raise IntegrityError("threat model report Markdown rendering is not deterministic")
        assert_no_redaction_markers(md_text, artifact_name=REPORT_MARKDOWN)

        html_text = render_threat_model_html(built.document)
        if html_text != render_threat_model_html(built.document):
            raise IntegrityError("threat model report HTML rendering is not deterministic")
        assert_no_redaction_markers(html_text, artifact_name=REPORT_HTML)

        md_path = unit.job.output_file(THREAT_MODEL_REPORTS, REPORT_MARKDOWN)
        html_path = unit.job.output_file(THREAT_MODEL_REPORTS, REPORT_HTML)
        atomic_bytes(md_path, md_text.encode("utf-8"))
        atomic_bytes(html_path, html_text.encode("utf-8"))
        return {
            "artifact": artifact_ref(run_root, md_path),
            "html": artifact_ref(run_root, html_path),
            "diagram_files": diagram_refs,
            "settings": settings.identity(),
            "gaps": [],
            "terminal_status": ProducerStatus.SUCCEEDED.value,
        }

    def render_pdf(unit: UnitContext) -> Mapping[str, Any]:
        started = time.monotonic()
        run_root = unit.job.run_root
        repo_root = _root(unit)
        settings = _settings(unit)
        receipt_schemas = _receipt_schemas(repo_root)
        loaded = unit.output("load.accepted_inputs")
        assembled = unit.output("report.assemble")

        report_on_disk = read_bound_json(run_root, assembled["artifact"])
        built = _reconstruct_built_report(run_root, loaded, settings)
        if canonical_json(built.payload) != canonical_json(report_on_disk):
            raise IntegrityError("threat-model-report.json disagrees with reconstructed report payload")

        result = _render_threat_model_pdf(
            run_root,
            unit.job.output_dir(THREAT_MODEL_REPORTS),
            built,
            report_ref=assembled["artifact"],
            settings=settings,
            repository_root=repo_root,
            executor_factory=executor_factory,
        )
        receipt_doc = read_bound_json(run_root, result["files"]["receipt"])
        _check_receipt_schema(receipt_schemas, receipt_doc)

        receipt_ev = [_gap_ref(run_root, result["files"]["receipt"])]
        pdf_gaps: list[dict[str, Any]] = []
        for gap_msg in result["gaps"]:
            is_retryable = result["status"] == "render_failed"
            code = GapCode.PRODUCER_FAILED if is_retryable else GapCode.PRODUCER_REPORTED_GAP
            pdf_gaps.append(
                producer_gap(
                    code,
                    str(gap_msg),
                    scope_id="pdf_renderer",
                    retryable=is_retryable,
                    evidence_refs=receipt_ev,
                )
            )
        unit.job.events.write(
            "THREAT_MODEL_REPORT_PDF_RENDERED",
            unit_id=unit.unit_id,
            status=result["status"],
            duration_ms=max(0, round((time.monotonic() - started) * 1000)),
        )
        return {
            "artifact": result["files"]["pdf"] or result["files"]["receipt"],
            "pdf": _pdf_record(result, result["files"]),
            "settings": settings.pdf_identity(),
            "gaps": pdf_gaps,
            "terminal_status": (
                ProducerStatus.COMPLETED_WITH_GAPS.value
                if pdf_gaps
                else ProducerStatus.SUCCEEDED.value
            ),
        }

    def publish_handoff(unit: UnitContext) -> Mapping[str, Any]:
        run_root = unit.job.run_root
        repo_root = _root(unit)
        loaded = unit.output("load.accepted_inputs")
        assembled = unit.output("report.assemble")
        rendered = unit.output("report.render")
        pdf_out = unit.output("report.render_pdf")

        upstream_handoffs = getattr(unit.job, "upstream_handoffs", None) or {}
        reverified = _load_verified_upstream(
            run_root,
            expected_handoff_sha256=upstream_handoffs.get(UPSTREAM_JOB),
        )
        if reverified["threat_model_handoff"] != loaded["threat_model_handoff"]:
            raise IntegrityError(
                "accepted job_threat_model_generation handoff changed during threat model report execution"
            )

        report_doc = read_bound_json(run_root, assembled["artifact"])
        _check_report_schema(repo_root, "threat-model-report.schema.json", report_doc)
        read_bound(run_root, rendered["artifact"])
        read_bound(run_root, rendered["html"])
        for diag_ref in rendered["diagram_files"]:
            read_bound(run_root, diag_ref)
        read_bound(run_root, pdf_out["pdf"]["latex"])
        read_bound(run_root, pdf_out["pdf"]["receipt"])
        if pdf_out["pdf"]["file"] is not None:
            read_bound(run_root, pdf_out["pdf"]["file"])

        joined_gaps: list[dict[str, Any]] = []
        seen_gap_ids: set[str] = set()
        for prev_unit in ("load.accepted_inputs", "report.assemble", "report.render", "report.render_pdf"):
            for gap in unit.output(prev_unit).get("gaps") or ():
                if isinstance(gap, Mapping):
                    gid = str(gap.get("gap_id") or "")
                    if gid not in seen_gap_ids:
                        seen_gap_ids.add(gid)
                        joined_gaps.append(dict(gap))

        terminal = (
            ProducerStatus.COMPLETED_WITH_GAPS.value
            if joined_gaps
            else ProducerStatus.SUCCEEDED.value
        )
        counts = dict(report_doc["counts"])
        handoff_payload = {
            "schema": THREAT_MODEL_REPORT_HANDOFF_SCHEMA,
            "report_schema": THREAT_MODEL_REPORT_SCHEMA,
            "artifact": assembled["artifact"],
            "markdown": rendered["artifact"],
            "html": rendered["html"],
            "diagram_files": rendered["diagram_files"],
            "threat_model_handoff": loaded["threat_model_handoff"],
            "counts": counts,
            "item_count": int(counts["system_threats"]),
            "pdf": pdf_out["pdf"],
            "gaps": joined_gaps,
            "terminal_status": terminal,
        }
        _check_report_schema(repo_root, "threat-model-report-handoff.schema.json", handoff_payload)
        unit.job.events.write(
            "THREAT_MODEL_REPORT_PUBLISHED",
            unit_id=unit.unit_id,
            counts=counts,
            pdf_state=pdf_out["pdf"]["state"],
            gap_count=len(joined_gaps),
        )
        return handoff_payload

    units = (
        Unit("load.accepted_inputs", load_inputs),
        Unit("report.assemble", assemble, ("load.accepted_inputs",)),
        Unit("report.render", render, ("load.accepted_inputs", "report.assemble")),
        Unit("report.render_pdf", render_pdf, ("load.accepted_inputs", "report.assemble")),
        Unit(
            "acceptance.publish_handoff",
            publish_handoff,
            ("load.accepted_inputs", "report.assemble", "report.render", "report.render_pdf"),
        ),
    )
    return Job(
        JOB_ID,
        NAME,
        UnitExecutor(units).execute,
        produces=PRODUCES,
        consumes=CONSUMES,
        schedule_after=SCHEDULE_AFTER,
        dispatch=DispatchClass.REVIEW_GRAPH,
        target_access=TargetAccess.ACCEPTED_EVIDENCE,
        always_execute=False,
        propagate_handoff=True,
        input_validators=(_validate,),
        schema_identity=THREAT_MODEL_REPORT_HANDOFF_SCHEMA,
        units=units,
        strict_gaps=True,
    )
