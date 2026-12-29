"""End-to-end unit tests for job_threat_model_report and threat_model_report rendering."""
from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
import shutil
from typing import Any, Callable

import pytest

from appsec_review.config import load_config
from appsec_review.container_runtime.executor import CommandOutcome, ContainerExecutor
from appsec_review.indexing.store import accepted_handoff
from appsec_review.interchange import ProducerStatus
from appsec_review.jobs.bound_artifacts import artifact_ref, read_bound, read_bound_json
from appsec_review.jobs.engineering_contracts import (
    THREAT_MODEL_REPORT_HANDOFF_SCHEMA,
    THREAT_MODEL_REPORT_SCHEMA,
)
from appsec_review.jobs.artifacts import (
    GENERATED_DFD,
    GENERATED_MODEL_EVIDENCE,
    GENERATED_MODEL_VIEWS,
    GENERATED_THREAT_MODEL,
    THREAT_MODEL_DOCUMENTS,
)
from appsec_review.jobs.job_threat_model_generation.job import PRODUCES as TM_PRODUCES
from appsec_review.jobs.job_threat_model_report import JOB_ID, build_job
from appsec_review.jobs.job_threat_model_report.job import (
    _check_report_schema,
    _load_verified_upstream,
    _read_declared_model,
)
from appsec_review.reporting.threat_model_report import (
    BuiltThreatModelReport,
    PieceReportView,
    build_threat_model_report,
    render_threat_model_html,
    render_threat_model_latex,
    render_threat_model_markdown,
)
from appsec_review.reporting.text import tex, tex_mono
from appsec_review.review.models import IntegrityError
from appsec_review.runtime import Job, JobRunner, Unit
from appsec_review.runtime.artifacts import unit_step_dir
from appsec_review.storage import atomic_bytes
from appsec_review.threat_model.assemble import assemble
from appsec_review.threat_model.contract import (
    Basis,
    EvidenceRecord,
    Fact,
    FactKind,
    Interaction,
    LaneResult,
    Limits,
    Origin,
    Publication,
    RESULT_SCHEMA,
    SourceSpan,
    canonical,
    cite,
)
from appsec_review.threat_model.documents import build_documents, plain
from appsec_review.threat_model.pieces import assign_pieces, link_piece_threats, project_piece_bundle
from appsec_review.threat_model.reference import load_reference
from appsec_review.threat_model.svg import render_svg_views
from appsec_review.threat_model.threats import bind_boundary_controls, enumerate_threats
from appsec_review.threat_model.validate import validate_documents
from tests.release_support import write_release
from tests.test_job_runtime import write_config

ROOT = Path(__file__).resolve().parents[3]
TM_JOB = "job_threat_model_generation"
IMAGE_TAG = "appsec-review/tool-report-latex:1.0.0"
IMAGE_ID = "sha256:" + "ab" * 32
PDF_BYTES = b"%PDF-1.5\n" + b"threat model report vector tikz dfd pdf " * 3 + b"\n%%EOF\n"
LIMITS = Limits()


def _fake_pdf_executor(
    seen: list[tuple[str, ...]],
    *,
    image_id: str = IMAGE_ID,
    render_status: int = 0,
    pdf: bytes | None = PDF_BYTES,
    timed_out: bool = False,
):
    class FixtureExecutor(ContainerExecutor):
        def _docker_bind_source(self, path):
            return path

    def factory(catalog, root):
        def runner(argv, timeout):
            seen.append(tuple(argv))
            if argv[1:3] == ("image", "inspect"):
                return CommandOutcome(0, image_id.encode("utf-8"), b"")
            if "run" in argv:
                mounts = [argv[i + 1] for i, value in enumerate(argv) if value == "--mount"]
                spec = next(item for item in mounts if "dst=/scratch" in item)
                scratch = Path(spec.split("src=", 1)[1].split(",dst=")[0])
                if pdf is not None:
                    (scratch / "report.pdf").write_bytes(pdf)
                (scratch / "report.log").write_bytes(b"xelatex compilation ok\n")
                (scratch / "report.pdfinfo.txt").write_bytes(b"Pages: 5\n")
                return CommandOutcome(render_status, b"stdout", b"stderr", timed_out=timed_out)
            if "inspect" in argv:
                return CommandOutcome(1, b"", b"No such container")
            return CommandOutcome(0, b"", b"")

        return FixtureExecutor(catalog, root, runner=runner)

    return factory


def _sample_threat_model_bundle(
    run_id: str,
    attempt_id: str = "attempt-0001",
    target_snapshot: str = "target-sha256:" + "7" * 64,
) -> dict[str, Any]:
    pub = Publication("job_tree_sitter_ast", "tree_sitter_ast", "ast", "shard-0000", "a" * 64)
    rec_auth = EvidenceRecord(
        "ent:auth:1",
        "call_site",
        "auth_server",
        {},
        pub,
        span=SourceSpan("authenticate.c", "b" * 64, 48, 55),
    )
    rec_io = EvidenceRecord(
        "ent:io:1",
        "call_site",
        "write_file",
        {},
        pub,
        span=SourceSpan("receiver.c", "c" * 64, 102, 118),
    )
    ev_auth = (cite(rec_auth, Basis.OBSERVED_SYNTAX, "test.auth"),)
    ev_io = (cite(rec_io, Basis.OBSERVED_SYNTAX, "test.io"),)

    facts = [
        Fact(
            FactKind.PROCESS,
            {"build_unit": "bu:rsync"},
            "rsync",
            Basis.VERIFIED_SEMANTIC,
            ev_auth,
            {
                "build_unit_id": "bu:rsync",
                "artifact_path": "rsync",
                "component_ids": ("comp:rsync",),
                "source_paths": ("authenticate.c", "receiver.c", "flist.c", "socket.c"),
                "source_roots": ("",),
                "built": True,
            },
        ),
        Fact(
            FactKind.INTERACTION,
            {"site": "authenticate.c:48"},
            "auth_server",
            Basis.OBSERVED_SYNTAX,
            ev_auth,
            {
                "interaction": Interaction.AUTH_VERIFY.value,
                "path": "authenticate.c",
                "source_class": "network_socket",
                "sink_class": "auth_check",
                "callee": "check_secret",
                "enclosing_symbol": "auth_server",
                "build_unit_id": "bu:rsync",
                "component_id": "comp:rsync",
                "guarded": True,
            },
        ),
        Fact(
            FactKind.INTERACTION,
            {"site": "receiver.c:102"},
            "receive_data",
            Basis.OBSERVED_SYNTAX,
            ev_io,
            {
                "interaction": Interaction.FILE_WRITE.value,
                "path": "receiver.c",
                "source_class": "network_stream",
                "sink_class": "filesystem",
                "callee": "do_open",
                "enclosing_symbol": "receive_data",
                "build_unit_id": "bu:rsync",
                "component_id": "comp:rsync",
                "guarded": False,
            },
        ),
        Fact(
            FactKind.MITIGATION_HINT,
            {"control": "ASVS-V2.2.1"},
            "ASVS-V2.2.1",
            Basis.DECLARED,
            ev_auth,
            {
                "control_id": "ASVS-V2.2.1",
                "title": "Challenge-response credential verification",
                "status": "implemented",
                "component_ids": ("comp:rsync",),
                "paths": ("authenticate.c",),
            },
        ),
    ]

    reference = load_reference(ROOT)
    lane = LaneResult(tuple(facts), (), ())
    mitigation_hints = tuple(f for f in facts if f.kind is FactKind.MITIGATION_HINT)
    base_assembly = assemble((lane,), reference, LIMITS, unit_id="test.assemble")
    pieced = assign_pieces(base_assembly, reference, LIMITS, emit_piece_models=True, unit_id="test.pieces")
    bound = bind_boundary_controls(pieced, mitigation_hints, LIMITS)
    raw_threats, _ = enumerate_threats(
        bound,
        reference,
        LIMITS,
        unit_id="test.threats",
        emit_element_stride_threats=True,
        mitigation_facts=mitigation_hints,
    )
    assembly, threats, _ = link_piece_threats(bound, raw_threats, LIMITS, unit_id="test.pieces")

    origin = Origin(run_id, attempt_id, target_snapshot, reference.sha256s)
    docs = build_documents(origin, assembly, threats, (), ())
    dfd_doc = plain(docs.dfd)
    tm_doc = plain(docs.threat_model)
    ev_doc = plain(docs.evidence)
    res_doc = plain(docs.result)
    validate_documents(dfd_doc, tm_doc, ev_doc, res_doc)

    svg_views, _ = render_svg_views(dfd_doc, tm_doc, LIMITS, unit_id="test.render")
    sys_svg = svg_views.get("threat-model.svg") or svg_views.get("dfd.svg") or ""
    piece_bundles: list[dict[str, Any]] = []
    for p_rec in sorted(tm_doc.get("pieces") or (), key=lambda p: str(p["id"])):
        pid = str(p_rec["id"])
        slug = str(p_rec["slug"])
        p_dfd, p_tm, p_ev, p_res = project_piece_bundle(pid, dfd_doc, tm_doc, result=res_doc)
        validate_documents(p_dfd, p_tm, p_ev, p_res)
        p_svg = svg_views.get(f"pieces/{slug}.svg") or ""
        piece_bundles.append(
            {
                "piece_id": pid,
                "slug": slug,
                "name": str(p_rec["name"]),
                "kind": str(p_rec["kind"]),
                "summary": str(p_rec["summary"]),
                "dfd": p_dfd,
                "threat_model": p_tm,
                "evidence": p_ev,
                "result": p_res,
                "svg": p_svg,
            }
        )

    return {
        "origin": origin,
        "assembly": assembly,
        "threats": threats,
        "dfd": dfd_doc,
        "threat_model": tm_doc,
        "evidence": ev_doc,
        "result": res_doc,
        "svg": sys_svg,
        "pieces": piece_bundles,
    }


def _runner_environment(
    tmp_path: Path,
    *,
    render_pdf: bool = True,
    enabled: bool = True,
    include_pieces: bool = True,
    max_threats_per_section: int = 200,
) -> tuple[Any, JobRunner]:
    write_release(tmp_path, ("job_fixture", TM_JOB, JOB_ID))
    shutil.copytree(
        ROOT / "data" / "reference" / "threat-model",
        tmp_path / "data" / "reference" / "threat-model",
        dirs_exist_ok=True,
    )
    repo_toml = (ROOT / "appsec-review.toml").read_text(encoding="utf-8")
    tm_section = repo_toml.split(f"[jobs.{TM_JOB}]", 1)[1].split(f"[jobs.{JOB_ID}]", 1)[0]
    cfg_path = write_config(tmp_path)
    with cfg_path.open("a", encoding="utf-8") as stream:
        stream.write('\n[review_policy.releases]\nplatform = "fixture/1"\nvalidation = "fixture/1"\n')
        stream.write(f"\n[jobs.{TM_JOB}]{tm_section}\n")
        stream.write(
            f'\n[jobs.{JOB_ID}]\nname = "threat_model_report"\nworkers = 1\n'
            f'\n[jobs.{JOB_ID}.settings]\n'
            f'enabled = {"true" if enabled else "false"}\n'
            f'include_pieces = {"true" if include_pieces else "false"}\n'
            f'include_roles_and_assumptions = true\n'
            f'include_boundary_controls = true\n'
            f'max_threats_per_section = {max_threats_per_section}\n'
            f'table_page_rows = 18\n'
            f'render_pdf = {"true" if render_pdf else "false"}\n'
            f'image_tag = "{IMAGE_TAG}"\n'
            f'render_timeout_seconds = 300\n'
            f'max_pdf_bytes = 33554432\n'
            f'\n[jobs.{JOB_ID}.steps.load]\nworkers = 1\n'
            f'[jobs.{JOB_ID}.steps.load.tasks.accepted_inputs]\n'
            f'\n[jobs.{JOB_ID}.steps.report]\nworkers = 1\n'
            f'[jobs.{JOB_ID}.steps.report.tasks.assemble]\n'
            f'[jobs.{JOB_ID}.steps.report.tasks.render]\n'
            f'[jobs.{JOB_ID}.steps.report.tasks.render_pdf]\n'
            f'\n[jobs.{JOB_ID}.steps.acceptance]\nworkers = 1\n'
            f'[jobs.{JOB_ID}.steps.acceptance.tasks.publish_handoff]\n'
        )
    config = load_config(cfg_path)
    return config, JobRunner(config)


def _execute_job(
    runner: JobRunner,
    job: Job,
    *,
    run_id: str,
    target_root: Path | None = None,
    source_fingerprint: str = "none",
    upstream_handoffs: dict[str, str] | None = None,
) -> dict[str, Any]:
    claim = runner.begin_attempt(
        job,
        run_id=run_id,
        target_root=target_root,
        source_fingerprint=source_fingerprint,
        upstream_handoffs=dict(upstream_handoffs or {}),
    )
    for unit in job.units:
        runner.execute_or_reuse_unit(job, claim, unit.unit_id)
    return dict(runner.finalize_attempt(job, claim))


def _publish_upstream_threat_model(runner: JobRunner) -> tuple[str, Path, str]:
    run_id, run_root = runner.runs.create(datetime(2026, 11, 30, tzinfo=UTC))
    snapshot = "target-sha256:" + "7" * 64
    target_dir = runner.config.runtime.repository_root / "target-fixture"
    target_dir.mkdir(parents=True, exist_ok=True)
    (target_dir / "authenticate.c").write_text("int auth_server(void) { return 0; }\n", encoding="utf-8")

    def publish_tm(unit):
        root = unit.job.run_root
        attempt_id = unit.job.attempt_id
        bundle = _sample_threat_model_bundle(root.name, attempt_id=attempt_id, target_snapshot=snapshot)

        artifacts: dict[str, dict[str, str]] = {}

        def _dest_for(logical_key: str) -> Path:
            if logical_key == "dfd.json" or (logical_key.startswith("pieces/") and logical_key.endswith("/dfd.json")):
                return unit.job.output_file(GENERATED_DFD, logical_key)
            if logical_key == "threat-model.json" or (
                logical_key.startswith("pieces/") and logical_key.endswith("/threat-model.json")
            ):
                return unit.job.output_file(GENERATED_THREAT_MODEL, logical_key)
            if logical_key == "evidence.json" or (
                logical_key.startswith("pieces/") and logical_key.endswith("/evidence.json")
            ):
                return unit.job.output_file(GENERATED_MODEL_EVIDENCE, logical_key)
            if logical_key.startswith("views/"):
                return unit.job.output_file(GENERATED_MODEL_VIEWS, logical_key.removeprefix("views/"))
            return unit.job.output_file(THREAT_MODEL_DOCUMENTS, logical_key)

        def _emit_bytes(logical_key: str, data: bytes) -> None:
            dest = _dest_for(logical_key)
            atomic_bytes(dest, data)
            artifacts[logical_key] = {**artifact_ref(root, dest), "size_bytes": len(data)}

        _emit_bytes("dfd.json", canonical(bundle["dfd"]))
        _emit_bytes("threat-model.json", canonical(bundle["threat_model"]))
        _emit_bytes("evidence.json", canonical(bundle["evidence"]))
        _emit_bytes("views/threat-model.svg", bundle["svg"].encode("utf-8"))

        for p_item in bundle["pieces"]:
            slug = p_item["slug"]
            _emit_bytes(f"pieces/{slug}/dfd.json", canonical(p_item["dfd"]))
            _emit_bytes(f"pieces/{slug}/threat-model.json", canonical(p_item["threat_model"]))
            _emit_bytes(f"pieces/{slug}/evidence.json", canonical(p_item["evidence"]))
            _emit_bytes(f"pieces/{slug}/result.json", canonical(p_item["result"]))
            _emit_bytes(f"views/pieces/{slug}.svg", p_item["svg"].encode("utf-8"))

        docs_with_arts = build_documents(
            bundle["origin"],
            bundle["assembly"],
            bundle["threats"],
            (),
            (),
            artifacts=artifacts,
        )
        res_plain = plain(docs_with_arts.result)
        res_dest = _dest_for("result.json")
        atomic_bytes(res_dest, canonical(res_plain))
        res_ref = artifact_ref(root, res_dest)

        return {
            "schema": RESULT_SCHEMA,
            "artifact": res_ref,
            "artifacts": dict(sorted({**artifacts, "result.json": res_ref}.items())),
            "counts": dict(res_plain["counts"]),
            "joined_gap_count": 0,
            "gaps": [],
            "terminal_status": ProducerStatus.SUCCEEDED.value,
        }

    from appsec_review.runtime.contracts import TargetAccess
    from appsec_review.runtime.units import UnitExecutor

    tm_units = (Unit("publication.publish_handoff", publish_tm),)
    tm_job = Job(
        TM_JOB,
        "threat_model_generation",
        UnitExecutor(tm_units).execute,
        units=tm_units,
        schema_identity=RESULT_SCHEMA,
        produces=TM_PRODUCES,
        target_access=TargetAccess.CHECKOUT,
        strict_gaps=True,
    )
    res = _execute_job(
        runner,
        tm_job,
        run_id=run_id,
        target_root=target_dir,
        source_fingerprint=snapshot,
    )
    assert res["status"]["status"] == "SUCCEEDED"
    tm_up = accepted_handoff(run_root, TM_JOB)
    assert tm_up is not None
    return run_id, run_root, tm_up.sha256


def test_direct_report_assembly_and_markdown_html_latex_renderers() -> None:
    bundle = _sample_threat_model_bundle("2026-11-30-0001")
    piece_views = [
        PieceReportView(
            piece_id=p["piece_id"],
            slug=p["slug"],
            name=p["name"],
            kind=p["kind"],
            summary=p["summary"],
            dfd=p["dfd"],
            threat_model=p["threat_model"],
            evidence=p["evidence"],
            svg=p["svg"],
        )
        for p in bundle["pieces"]
    ]
    built = build_threat_model_report(
        run_id="2026-11-30-0001",
        target_snapshot_id="target-sha256:" + "7" * 64,
        upstream_handoff={
            "job_id": TM_JOB,
            "attempt_id": "attempt-0001",
            "handoff_sha256": "f" * 64,
            "terminal_status": "SUCCEEDED",
        },
        system_dfd=bundle["dfd"],
        system_threat_model=bundle["threat_model"],
        system_evidence=bundle["evidence"],
        system_result=bundle["result"],
        system_svg=bundle["svg"],
        pieces=piece_views,
    )

    report_payload = built.payload
    assert report_payload["schema"] == THREAT_MODEL_REPORT_SCHEMA
    assert report_payload["counts"]["system_threats"] >= 2
    assert report_payload["counts"]["pieces"] >= 1
    rows = report_payload["system"]["issues"]
    assert rows[0]["finding_id"] == "TM-0001"
    assert any("(" in r["stride_display"] for r in rows)
    assert all("control_assessments" in r and "control_name" not in r for r in rows)

    md = render_threat_model_markdown(report_payload)
    assert "![Overall System Threat Model](diagrams/system-dfd.svg)" in md
    assert "| Finding ID | STRIDE CAT | Expected controls | Description of issue |" in md
    assert "TM-0001" in md

    html_out = render_threat_model_html(built.document)
    assert "data:image/svg+xml;base64," in html_out
    assert "<th>Finding ID</th>" in html_out
    assert "<th>STRIDE CAT</th>" in html_out
    assert "<th>Expected controls</th>" in html_out
    assert "<th>Description of issue</th>" in html_out

    tex_out = render_threat_model_latex(built.document)
    assert r"\begin{tikzpicture}" in tex_out
    assert "Finding ID" in tex_out and "STRIDE CAT" in tex_out
    assert "Expected controls" in tex_out and "Description of issue" in tex_out


def _assessment_inputs() -> dict[str, Any]:
    fact = {"ref": "ev:" + "a" * 16, "locator": "check.c:4-6#b20-50@" + "a" * 64}
    context = {"ref": "ev:" + "b" * 16, "locator": "route.c:18-20@" + "b" * 64}
    control = {
        "release": "example crosswalk", "release_sha256": "d" * 64,
        "requirement_id": "V2.2.1", "failure_mode": "FM-AUTH",
    }
    partial = {
        "expected": control, "unmapped_reason": None,
        "state": "partially_supported", "established": "The check precedes dispatch.",
        "evidence_refs": [fact["ref"]], "missing_fact": "Show the denied branch.", "supplier_role": "Code owner",
    }
    unknown = {
        "expected": {**control, "requirement_id": "V3.1.1", "failure_mode": "FM-STORAGE"},
        "unmapped_reason": None,
        "state": "cannot_verify", "established": None, "evidence_refs": [],
        "missing_fact": "Show the file policy.", "supplier_role": "Storage owner",
    }
    flow_id = "flow:" + "1" * 16
    common = {"flow_ids": [flow_id], "question": "Which checks apply?", "evidence": [context]}
    auth = {**common, "id": "threat:" + "2" * 16, "stride": "spoofing", "control_assessments": [partial],
            "mitigation": {"state": "partially_mitigated", "evidence": [fact]}}
    storage = {**common, "id": "threat:" + "3" * 16, "stride": "tampering", "control_assessments": [unknown],
               "mitigation": {"state": "not_examined", "evidence": []}}
    unmapped = {**storage, "id": "threat:" + "4" * 16, "stride": "repudiation", "control_assessments": [{
        **unknown, "expected": None, "unmapped_reason": "No exact pair for this question.",
        "missing_fact": "Show the audit rule.", "supplier_role": "Audit owner",
    }]}
    dfd = {"flows": [{
        "id": flow_id, "source": "client", "target": "server", "crosses": ["external"],
        "attributes": {"boundary_controls": [{
            "control_id": "Firewall", "state": "context_only", "summary": "Packet filter on crossing.",
        }]},
    }, {"id": "flow:" + "9" * 16, "source": "other", "target": "server", "crosses": ["external"]}]}
    tm = {"schema": "appsec-review/generated-threat-model/2", "threats": [auth, storage, unmapped]}
    ev = {"references": [fact, context]}
    return {
        "run_id": "example", "target_snapshot_id": "snapshot",
        "upstream_handoff": {"attempt_id": "attempt", "handoff_sha256": "c" * 64},
        "system_dfd": dfd, "system_threat_model": tm, "system_evidence": ev, "system_result": {}, "system_svg": "",
        "pieces": [PieceReportView("piece:example", "auth", "Auth", "subsystem", "Auth scope",
                                  dfd, {**tm, "threats": [auth]}, ev, "")],
    }


def _rendered(built: BuiltThreatModelReport) -> tuple[tuple[str, Callable[[str], str]], ...]:
    return (
        (render_threat_model_markdown(built.payload), str), (render_threat_model_html(built.document), str),
        (render_threat_model_latex(built.document), tex),
    )


def test_scoped_assessments_keep_distinct_facts_for_threats_on_same_crossing_in_all_views() -> None:
    built = build_threat_model_report(**_assessment_inputs())
    _check_report_schema(ROOT, "threat-model-report.schema.json", built.payload)
    system, piece = built.payload["system"], built.payload["pieces"][0]
    auth, storage, unmapped = system["issues"]
    assert piece["issues"] == [auth]
    verified, = auth["control_assessments"]
    unverified, = storage["control_assessments"]
    assert verified["expected"]["requirement_id"] == "V2.2.1"
    assert verified["citations"] == [{"ref": "ev:" + "a" * 16, "locator": "check.c:4-6"}]
    assert auth["primary_locator"] == storage["primary_locator"] == "route.c:18-20"
    assert unverified["established"] is None and unverified["citations"] == []
    no_pair, = unmapped["control_assessments"]
    assert no_pair["expected"] is None and no_pair["unmapped_reason"] == "No exact pair for this question."
    assert "Firewall" not in str(system["issues"])
    assert system["boundary_observations"] == piece["boundary_observations"]
    assert system["boundary_observations"][0]["summary"] == "Packet filter on crossing."
    for output, encode in _rendered(built):
        # Canonical control-assessment detail facts appear once globally; piece cross-reference
        # tables summarize status without duplicating 20-row detail cards per piece.
        for text in (
            "The check precedes dispatch.",
            "check.c:4-6",
            "Show the denied branch.",
            "Code owner",
            "FM-AUTH",
            "Show the file policy.",
            "Storage owner",
            "FM-STORAGE",
            "No exact pair for this question.",
            "Show the audit rule.",
            "Audit owner",
        ):
            assert output.count(encode(text)) == 1
        # Concise status and boundary observations appear in both Overall System and Piece summaries.
        for text in (
            "Partially supported",
            "Other boundary observations",
            "Packet filter on crossing.",
            "No boundary observation recorded.",
            "Firewall",
            "Cannot verify",
        ):
            assert output.count(encode(text)) == 2
        assert "unmitigated" not in output

    md_out = render_threat_model_markdown(built.payload)
    html_out = render_threat_model_html(built.document)
    tex_out = render_threat_model_latex(built.document)
    assert '<a id="tm-TM-0001"></a>' in md_out and "[`TM-0001`](#tm-TM-0001)" in md_out
    assert 'id="tm-TM-0001"' in html_out and 'href="#tm-TM-0001"' in html_out
    assert r"\hypertarget{tm-TM-0001}" in tex_out and r"\hyperlink{tm-TM-0001}" in tex_out


def test_a_verified_failure_is_shown_with_its_own_citation_in_all_views() -> None:
    inputs = _assessment_inputs()
    storage = inputs["system_threat_model"]["threats"][1]
    citation = {"ref": "ev:" + "c" * 16, "locator": "owasp-gap:7"}
    inputs["system_evidence"]["references"].append(citation)
    storage["mitigation"] = {"state": "gap_identified", "evidence": [citation]}
    storage["priority_factors"] = [
        {"factor": "mitigation", "points": 2, "reason": "verified control failure: V3.1.1 in store at file.c:9"}]
    storage["control_assessments"][0]["missing_fact"] = (
        "Fix or refute the verified failure of V3.1.1 in store at file.c:9. Also: Show the file policy.")
    inputs["pieces"] = [PieceReportView("piece:example", "auth", "Auth", "subsystem", "Auth scope",
                                        inputs["system_dfd"], inputs["system_threat_model"], inputs["system_evidence"], "")]
    built = build_threat_model_report(**inputs)
    _check_report_schema(ROOT, "threat-model-report.schema.json", built.payload)
    rows = {item["threat_id"]: item for item in built.payload["system"]["issues"]}
    assert rows[storage["id"]]["verified_failure"] == {
        "summary": "verified control failure: V3.1.1 in store at file.c:9", "citations": [citation]}
    assert sum("verified_failure" in item for item in rows.values()) == 1
    for output, encode in _rendered(built):
        assert output.count(encode("verified control failure: V3.1.1 in store at file.c:9")) == 1
        assert output.count(encode("owasp-gap:7")) == 1
        assert encode("V3.1.1: Verified failure") in output and encode("V3.1.1: Cannot verify") not in output


@pytest.mark.parametrize("missing_from", ["mitigation", "evidence_document"])
def test_unresolved_scoped_citation_is_not_replaced_by_threat_or_flow_evidence(missing_from: str) -> None:
    inputs = _assessment_inputs()
    auth = inputs["system_threat_model"]["threats"][0]
    if missing_from == "mitigation":
        auth["mitigation"]["evidence"] = []
    else:
        inputs["system_evidence"]["references"].pop(0)
    with pytest.raises(ValueError, match="unresolved threat-specific mitigation citation"):
        build_threat_model_report(**inputs)


def _gap(code: str, reason: str, scope_id: str = "scope") -> dict[str, Any]:
    return {"schema": "appsec-review/producer-gap/1", "code": code, "reason": reason, "scope_id": scope_id}


def _incomplete_inputs() -> dict[str, Any]:
    inputs = _assessment_inputs()
    inputs["system_result"] = {"gaps": [
        *(_gap("producer_reported_gap", f"job_example_{i}/records was accepted with {i} upstream gaps (coverage partial)")
          for i in range(1, 6)),
        _gap("input_unavailable", "job_example/cpg is disabled in configuration"),
        _gap("location_unresolved", "12 of 40 interaction sites belong to no known process and have no flow"),
        _gap("truncated", "assembly.max_flows reached its bound of 40; the result is not complete; 7 were left out"),
        *(_gap("parser_error", f"unit {i} could not be read from src/platform/win32/net_socket.cpp") for i in (3, 4)),
    ]}
    inputs["system_threat_model"] |= {
        "unknowns": [{"id": "u1", "kind": "assumption_unverified", "statement": "The gateway checks every caller."}],
        "assets": [{"id": "a1", "name": "Session store", "held_by": []}, {"id": "a2", "name": "Held", "held_by": ["p"]}],
        "pieces": [{"id": "p1", "name": "Update service", "element_ids": []}, {"id": "p2", "name": "Full", "element_ids": ["e"]}],
    }
    return inputs


def test_coverage_section_says_what_is_missing_most_important_first_in_every_format() -> None:
    built = build_threat_model_report(**_incomplete_inputs(), gaps_path="jobs/x/out/result.json",
                                      model_path="jobs/x/out/threat-model.json")
    _check_report_schema(ROOT, "threat-model-report.schema.json", built.payload)
    coverage = built.payload["coverage"]
    assert [(topic["key"], topic["count"]) for topic in coverage["topics"]] == [
        ("limits_reached", 1), ("evidence_unavailable", 3), ("no_known_owner", 2), ("nothing_located", 1),
        ("evidence_partial", 5), ("open_questions", 1),
    ]
    partial, = coverage["topics"][4]["reasons"]
    assert (partial["count"], len(partial["examples"]), partial["more_examples"]) == (5, 3, 2)
    parser = coverage["topics"][1]["reasons"][0]
    assert (parser["text"], parser["count"]) == ("unit ... could not be read from ...", 2)
    for output, encode in _rendered(built):
        positions = [output.index(encode(text)) for text in (
            "What this model does not cover",
            "Missing evidence says nothing about whether a part is secure.",
            "jobs/x/out/",
            "Limits reached", "The limit on assembly.max_flows was reached",
            "Evidence not available", "src/platform/win32/net_socket.cpp",
            "belong to no known program", "12 of 40 interaction sites",
            "Nothing located", "Update service",
            "Evidence only partly complete", "and 2 more",
            "Open questions in the model", "The gateway checks every caller.",
            "Overall System Threat Model",
        )]
        assert positions[:-1] == sorted(positions[:-1])
        assert "Session store" in output
        assert "Named coverage gaps" not in output


def test_coverage_section_is_bounded_and_counts_what_it_leaves_out() -> None:
    inputs = _assessment_inputs()
    words = ("alpha", "beta", "gamma", "delta", "epsilon", "zeta", "eta")
    inputs["system_result"] = {"gaps": [_gap("parser_error", f"{word} failed") for word in words]}
    built = build_threat_model_report(**inputs)
    _check_report_schema(ROOT, "threat-model-report.schema.json", built.payload)
    topic, = built.payload["coverage"]["topics"]
    assert (topic["count"], len(topic["reasons"]), topic["more_reasons"]) == (7, 5, 2)
    for output, _ in _rendered(built):
        assert "and 2 more reasons (2 items); see the full list" in output


def test_coverage_section_without_reported_gaps_does_not_claim_completeness() -> None:
    built = build_threat_model_report(**_assessment_inputs(), include_roles_and_assumptions=False)
    assert built.payload["coverage"]["topics"] == []
    for output, encode in _rendered(built):
        assert encode("This does not show that the model is complete") in output


def test_report_published_before_the_coverage_section_still_validates_and_renders() -> None:
    payload = dict(build_threat_model_report(**_assessment_inputs()).payload)
    del payload["coverage"]
    _check_report_schema(ROOT, "threat-model-report.schema.json", payload)
    assert "What this model does not cover" not in render_threat_model_markdown(payload)


def test_historical_model_preserves_recorded_mitigation_without_backfilling_expectations() -> None:
    inputs = _assessment_inputs()
    model = inputs["system_threat_model"]
    model["schema"] = "appsec-review/generated-threat-model/1"
    for threat in model["threats"]:
        del threat["control_assessments"]
    model["threats"][0]["related_controls"] = [{"control_id": "Recorded control", "status": "declared"}]
    built = build_threat_model_report(**{**inputs, "pieces": []})
    _check_report_schema(ROOT, "threat-model-report.schema.json", built.payload)
    rows = built.payload["system"]["issues"]
    assert all("control_assessments" not in row for row in rows)
    assert rows[0]["legacy_mitigation"]["state"] == "partially_mitigated"
    assert rows[0]["legacy_mitigation"]["related_controls"] == ["Recorded control (declared)"]
    assert rows[0]["legacy_mitigation"]["citations"][0]["locator"] == "check.c:4-6"
    assert "Firewall" not in str(rows)
    for output, _ in _rendered(built):
        assert "Legacy recorded mitigation" in output and "Recorded control (declared)" in output
        assert "Not assessed (legacy model)" in output
        assert output.count("Firewall") == 1 and "Who can supply it" not in output
    with pytest.raises(ValueError, match="original run"):
        render_threat_model_markdown({"schema": "appsec-review/threat-model-report/1"})


def test_current_job_does_not_admit_historical_bytes_as_new_model(tmp_path: Path) -> None:
    model = tmp_path / "model.json"
    model.write_bytes(canonical({"schema": "appsec-review/generated-threat-model/1"}))
    with pytest.raises(IntegrityError, match="do not match declared input"):
        _read_declared_model(tmp_path, artifact_ref(tmp_path, model))


def _publish_result(run_root: Path, accepted_ho: dict[str, Any]) -> dict[str, Any]:
    import json

    ctrl = accepted_ho["outputs"]["acceptance.publish_handoff"]
    assert set(ctrl.keys()) >= {"schema", "terminal_status", "item_count", "artifact", "gaps"}
    attempt_id = accepted_ho["attempt_id"]
    attempt_root = run_root / "jobs" / JOB_ID / "default" / attempt_id
    res_path = unit_step_dir(attempt_root, "acceptance.publish_handoff") / "result.json"
    return dict(json.loads(res_path.read_text(encoding="utf-8")))


def test_job_runner_publishes_pdf_html_markdown_and_diagrams(tmp_path: Path) -> None:
    config, runner = _runner_environment(tmp_path, render_pdf=True)
    run_id, run_root, tm_sha = _publish_upstream_threat_model(runner)

    seen_cmds: list[tuple[str, ...]] = []
    pinned_id = str(config.job(JOB_ID).settings["image_id"])
    job = build_job(repository_root=ROOT, executor_factory=_fake_pdf_executor(seen_cmds, image_id=pinned_id))

    result = _execute_job(
        runner,
        job,
        run_id=run_id,
        upstream_handoffs={TM_JOB: tm_sha},
    )
    assert result["status"]["status"] == "SUCCEEDED"

    published = accepted_handoff(run_root, JOB_ID)
    assert published is not None
    payload = _publish_result(run_root, published.handoff)
    assert payload["schema"] == THREAT_MODEL_REPORT_HANDOFF_SCHEMA
    assert payload["terminal_status"] == "SUCCEEDED"
    assert payload["pdf"]["state"] == "rendered"
    assert read_bound(run_root, payload["pdf"]["file"]) == PDF_BYTES
    markdown = read_bound(run_root, payload["markdown"])
    html = read_bound(run_root, payload["html"])
    latex = read_bound(run_root, payload["pdf"]["latex"])
    assert b"![Overall System Threat Model" in markdown
    assert b"data:image/svg+xml;base64," in html
    for output in (markdown, html, latex):
        assert b"Expected controls" in output and b"Other boundary observations" in output
    assert len(payload["diagram_files"]) >= 2
    report_json = read_bound_json(run_root, payload["artifact"])
    assert report_json["schema"] == THREAT_MODEL_REPORT_SCHEMA
    assert report_json["counts"]["system_threats"] >= 2
    full_list = report_json["coverage"]["full_list"]
    assert (run_root / full_list["gaps"]).name == "result.json" and (run_root / full_list["gaps"]).is_file()
    assert (run_root / full_list["model"]).name == "threat-model.json" and (run_root / full_list["model"]).is_file()
    assert any("run" in cmd for cmd in seen_cmds)


def test_job_runner_handles_pdf_disabled_and_pdf_container_failure_gaps(tmp_path: Path) -> None:
    # Case 1: render_pdf = False -> COMPLETED_WITH_GAPS (non-retryable policy gap) with pdf.state == "not_rendered"
    _, runner_no_pdf = _runner_environment(tmp_path / "no_pdf", render_pdf=False)
    run_id_1, run_root_1, tm_sha_1 = _publish_upstream_threat_model(runner_no_pdf)
    res_1 = _execute_job(
        runner_no_pdf,
        build_job(
            repository_root=ROOT,
            executor_factory=lambda *_: pytest.fail("PDF executor should not run when render_pdf=False"),
        ),
        run_id=run_id_1,
        upstream_handoffs={TM_JOB: tm_sha_1},
    )
    assert res_1["status"]["status"] == "COMPLETED_WITH_GAPS"
    pub_1 = accepted_handoff(run_root_1, JOB_ID)
    assert pub_1 is not None
    verified_ref = pub_1.handoff["outputs"]["load.accepted_inputs"]["artifact"]
    verified_doc = read_bound_json(run_root_1, verified_ref)
    assert verified_doc["upstream_handoffs"] == {TM_JOB: tm_sha_1}
    out_1 = _publish_result(run_root_1, pub_1.handoff)
    assert out_1["pdf"]["state"] == "not_rendered"
    assert out_1["pdf"]["file"] is None
    assert len(out_1["gaps"]) == 1
    assert out_1["gaps"][0]["code"] == "producer_reported_gap"
    assert out_1["gaps"][0]["retryable"] is False

    # Case 2: XeLaTeX container fails -> COMPLETED_WITH_GAPS with retryable producer_failed gap
    cfg_fail, runner_fail = _runner_environment(tmp_path / "fail_pdf", render_pdf=True)
    run_id_2, run_root_2, tm_sha_2 = _publish_upstream_threat_model(runner_fail)
    pinned_id = str(cfg_fail.job(JOB_ID).settings["image_id"])
    res_2 = _execute_job(
        runner_fail,
        build_job(
            repository_root=ROOT,
            executor_factory=_fake_pdf_executor([], image_id=pinned_id, render_status=1, pdf=None),
        ),
        run_id=run_id_2,
        upstream_handoffs={TM_JOB: tm_sha_2},
    )
    assert res_2["status"]["status"] == "COMPLETED_WITH_GAPS"
    pub_2 = accepted_handoff(run_root_2, JOB_ID)
    assert pub_2 is not None
    out_2 = _publish_result(run_root_2, pub_2.handoff)
    assert out_2["terminal_status"] == "COMPLETED_WITH_GAPS"
    assert out_2["pdf"]["state"] == "render_failed"
    assert len(out_2["gaps"]) == 1
    assert out_2["gaps"][0]["schema"] == "appsec-review/producer-gap/1"
    assert out_2["gaps"][0]["code"] == "producer_failed"
    assert out_2["gaps"][0]["retryable"] is True


def test_job_runner_rejects_tampered_upstream_dfd_artifact(tmp_path: Path) -> None:
    _, runner = _runner_environment(tmp_path, render_pdf=False)
    run_id, run_root, tm_sha = _publish_upstream_threat_model(runner)
    tm_handoff = accepted_handoff(run_root, TM_JOB)
    assert tm_handoff is not None

    with pytest.raises(IntegrityError, match="disagrees with claimed upstream_handoffs pin"):
        _load_verified_upstream(run_root, expected_handoff_sha256="0" * 64)

    tm_res_ref = tm_handoff.handoff["outputs"]["publication.publish_handoff"]["artifact"]
    tm_res_doc = read_bound_json(run_root, tm_res_ref)
    dfd_rel = tm_res_doc["artifacts"]["dfd.json"]["path"]
    dfd_file = run_root / dfd_rel
    dfd_file.parent.chmod(0o755)
    dfd_file.chmod(0o644)
    dfd_file.write_bytes(b'{"tampered": true}\n')

    with pytest.raises((IntegrityError, ValueError)):
        _execute_job(
            runner,
            build_job(repository_root=ROOT),
            run_id=run_id,
            upstream_handoffs={TM_JOB: tm_sha},
        )


def test_decomposed_subsystem_enclosing_process_boundary_validates_and_isolates_pieces() -> None:
    bundle = _sample_threat_model_bundle("2026-11-30-0001")
    dfd_doc = bundle["dfd"]
    proc_names = [e["name"] for e in dfd_doc["elements"] if e["kind"] == "process"]
    assert any("Authentication and Session" in name for name in proc_names)
    assert any("Storage and File Transfer" in name for name in proc_names)

    enclosing = [
        b for b in dfd_doc["boundaries"]
        if b["kind"] == "process" and "Application process boundary enclosing rsync" in b.get("name", "")
    ]
    assert len(enclosing) == 1
    pbid = enclosing[0]["id"]
    assert len(enclosing[0]["inside"]) >= 2
    assert any(pbid in f["crosses"] for f in dfd_doc["flows"])

    # Authentication and data_storage piece projections validate cleanly and isolate their own subsystem
    pieces_by_kind = {p["kind"]: p for p in bundle["pieces"]}
    auth_procs = [e["name"] for e in pieces_by_kind["authentication"]["dfd"]["elements"] if e["kind"] == "process"]
    storage_procs = [e["name"] for e in pieces_by_kind["data_persistence"]["dfd"]["elements"] if e["kind"] == "process"]
    assert auth_procs == ["rsync: Authentication and Session"]
    assert storage_procs == ["rsync: Storage and File Transfer"]


def test_multi_piece_report_deduplicates_detail_cards_coalesces_boundaries_and_scales_tikz() -> None:
    inputs = _assessment_inputs()
    base_piece: PieceReportView = inputs["pieces"][0]
    repeated_pieces = [
        PieceReportView(
            piece_id=f"piece:sub-{idx}",
            slug=f"sub-{idx}",
            name=f"Subsystem {idx}",
            kind=base_piece.kind,
            summary=base_piece.summary,
            dfd=base_piece.dfd,
            threat_model=base_piece.threat_model,
            evidence=base_piece.evidence,
            svg=base_piece.svg,
        )
        for idx in range(10)
    ]
    # Add repeated identical boundary observations across multiple flows to verify display coalescing.
    extra_flows = [
        {
            "id": f"flow:{idx:016x}",
            "source": "el:client",
            "target": "el:server",
            "crosses": ["tb:edge"],
            "boundary_controls": [
                {"name": "Firewall", "state": "observed", "summary": "Packet filter on crossing.", "locator": ""}
            ],
        }
        for idx in range(1, 6)
    ]
    inputs["system_dfd"]["flows"].extend(extra_flows)

    built = build_threat_model_report(**{**inputs, "pieces": repeated_pieces})
    _check_report_schema(ROOT, "threat-model-report.schema.json", built.payload)
    # Raw JSON preserves all 7 crossing observations, while rendered views coalesce duplicate Firewall rows.
    assert len(built.payload["system"]["boundary_observations"]) == 7

    md_out = render_threat_model_markdown(built.payload)
    html_out = render_threat_model_html(built.document)
    tex_out = render_threat_model_latex(built.document)

    # Even across 10 pieces, canonical detail card text appears ONCE in every rendered view.
    for output, encode in ((md_out, lambda s: s), (html_out, lambda s: s), (tex_out, tex)):
        assert output.count(encode("The check precedes dispatch.")) == 1
        assert output.count(encode("Show the denied branch.")) == 1

    # Exactly 1 hypertarget/anchor per Finding ID, with cross-reference links from all 10 pieces + system table.
    assert tex_out.count(r"\hypertarget{tm-TM-0001}") == 1
    assert tex_out.count(r"\hyperlink{tm-TM-0001}") == 11
    assert r"\begin{longtable}" in tex_out
    assert r"\setlength{\headheight}{18pt}" in tex_out
    assert "flow:0000000000000001 (+4 more)" in md_out
    assert "flow:0000000000000001 (+4 more)" in html_out
    assert tex_mono("flow:0000000000000001 (+4 more)") in tex_out

    # When Overall System truncates at max_threats_per_section=1, a piece threat unseen in System
    # still receives its canonical card and target once on first piece appearance.
    storage_piece = PieceReportView(
        piece_id="piece:storage",
        slug="storage",
        name="Storage Piece",
        kind="data_persistence",
        summary="Storage scope",
        dfd=base_piece.dfd,
        threat_model={
            **base_piece.threat_model,
            "threats": [inputs["system_threat_model"]["threats"][1]],
        },
        evidence=base_piece.evidence,
        svg=base_piece.svg,
    )
    trunc_built = build_threat_model_report(
        **{**inputs, "pieces": [storage_piece, base_piece], "max_threats_per_section": 1}
    )
    trunc_tex = render_threat_model_latex(trunc_built.document)
    assert trunc_tex.count(r"\hypertarget{tm-TM-0001}") == 1
    assert trunc_tex.count(r"\hypertarget{tm-TM-0002}") == 1
    assert trunc_tex.count(tex("Show the file policy.")) == 1

    # Verify oversized DFD coordinates scale safely within _MAX_TIKZ_DIM_PT (never approaching TeX \maxdimen).
    from dataclasses import replace
    from appsec_review.reporting.model import DfdDiagram, DfdNode

    huge_dfd = DfdDiagram(
        title="Huge DFD",
        width=18000.0,
        height=12000.0,
        nodes=(
            DfdNode(
                node_id="n1",
                kind="process",
                label="Giant Node",
                x=17500.0,
                y=11500.0,
                width=400.0,
                height=300.0,
            ),
        ),
        edges=(),
        boundaries=(),
    )
    scaled_doc = replace(built.document, blocks=(huge_dfd,))
    scaled_tex = render_threat_model_latex(scaled_doc)
    assert "(2400.000,1600.000)" in scaled_tex
    assert "18000.000" not in scaled_tex
