"""Manual integration of job_threat_model_generation through the real JobRunner (T-107 / T-5275).

Drives whole-job JobRunner and ResumePlanner execution end-to-end over immutable
``jobs/<producer>/<instance>/current/out/<artifact_name>/`` directories and ``Artifact`` contracts.
"""
from __future__ import annotations

from dataclasses import replace
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
from typing import Any, Mapping, Sequence

import pytest

from appsec_review.config import load_config
from appsec_review.indexing.inventory import InventoryInputs, build_inventory, compile_glob
from appsec_review.indexing.store import accepted_handoff
from appsec_review.interchange import GAP_SCHEMA, GapCode
from appsec_review.jobs.artifacts import (
    ARTIFACTS_BY_JOB,
    GENERATED_DFD,
    GENERATED_MODEL_EVIDENCE,
    GENERATED_MODEL_VIEWS,
    GENERATED_OTM,
    GENERATED_THREAT_MODEL,
    GENERATED_THREAT_SARIF,
    GENERATED_TM7,
    THREAT_MODEL_DOCUMENTS,
    THREAT_MODEL_OBSERVATIONS,
)
from appsec_review.jobs.job_threat_model_generation import build_job
from appsec_review.jobs.job_threat_model_generation.job import (
    CONSUMES,
    DEPLOYMENT_GAP,
    INTERACTIONS,
    LOAD,
    PRODUCES,
    PUBLISH,
    RENDER,
    STRUCTURE,
    ThreatModelGenerationFailed,
)
from appsec_review.observability import write_run_metrics
from appsec_review.retrieval import (
    EntityKind,
    EntityRecord,
    IndexBuilder,
    IndexIdentity,
    LogicalIdentity,
    SourceLocation,
    write_manifest,
)
from appsec_review.runtime import JobRunner, Unit, UnitExecutor, job_is_enabled
from appsec_review.runtime.artifacts import (
    INSTANCE_STATUS_SCHEMA,
    flip_current_symlink,
    read_instance_status,
    resolve_current_attempt,
    unit_step_dir,
    unseal_tree,
)
from appsec_review.runtime.launch import complete, launch, launch_inputs
from appsec_review.runtime.registry import builtin_registry
from appsec_review.runtime.resume import ResumePlanner, current_instance_attempts
from appsec_review.storage import atomic_json, file_sha256
from appsec_review.threat_model.codec import evidence_ref_from_plain
from appsec_review.threat_model.contract import (
    AUTHORITY,
    DFD_SCHEMA,
    EVIDENCE_SCHEMA,
    JOB_ID,
    RESULT_SCHEMA,
    THREAT_MODEL_SCHEMA,
    InputState,
    Limits,
    canonical,
)
from appsec_review.threat_model.index_view import (
    BASE_DECLARED_INPUTS,
    DECLARED_INPUTS,
    OWASP_SHARD_SCHEMA,
    IndexEvidenceView,
    _DEFAULT_SQLITE_INDEX_BY_ARTIFACT,
    _infer_legacy_shard_owner,
)
from appsec_review.threat_model.reference import load_reference
from appsec_review.threat_model.render import render_dot, render_markdown, render_mermaid
from appsec_review.threat_model.validate import validate_documents
from tests.release_support import write_release
from tests.telemetry_support import assert_job_lifecycle, job_events

pytestmark = pytest.mark.integration

ROOT = Path(__file__).resolve().parents[3]
FIXTURE = ROOT / "tests" / "fixtures" / "threat_model" / "client_server_c"
RUN_ID = "2026-11-12-0001"
SNAPSHOT = "target-sha256:" + "7" * 64
CATALOG, SYNTAX = "job_target_catalog", "job_tree_sitter_ast"
UNIT = "native-cmake-0001"
SETTINGS = "[jobs.job_threat_model_generation.settings]\nenabled = true\n"
REPORT_SETTINGS = "[jobs.job_threat_model_report.settings]\nenabled = true\n"
CALLEES = ("accept", "connect", "fopen", "listen", "recv")
POINTS = [
    {"name": "echo-server", "kind": "executable", "evidence": "CMakeLists.txt:4", "sources": ["server.c"],
     "include_dirs": []},
    {"name": "echo-client", "kind": "executable", "evidence": "CMakeLists.txt:5", "sources": ["client.c"],
     "include_dirs": []},
]


@pytest.fixture(autouse=True)
def _no_disk_flush(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(os, "fsync", lambda descriptor: None)


def _classic_mode_toml(text: str) -> str:
    replacements = (
        ("emit_element_stride_threats = true\n", "emit_element_stride_threats = false\n"),
        ("emit_piece_models = true\n", "emit_piece_models = false\n"),
        ("emit_tm7 = true\n", "emit_tm7 = false\n"),
        ("emit_otm = true\n", "emit_otm = false\n"),
        ("emit_svg = true\n", "emit_svg = false\n"),
        ("emit_sarif = true\n", "emit_sarif = false\n"),
        ("require_deployment_inventory = false\n", "require_deployment_inventory = true\n"),
    )
    for old, new in replacements:
        assert old in text or new in text, old
        text = text.replace(old, new, 1)
    return text


def _config(
    tmp_path: Path,
    *,
    enabled: bool = True,
    full_exports: bool = False,
    edit: Any = None,
    profile: str | None = None,
):
    text = (ROOT / "appsec-review.toml").read_text(encoding="utf-8")
    assert text.count(SETTINGS) == 1
    assert text.count(REPORT_SETTINGS) == 1
    if not enabled:
        text = text.replace(SETTINGS, SETTINGS.replace("true", "false"))
        text = text.replace(REPORT_SETTINGS, REPORT_SETTINGS.replace("true", "false"))
    if not full_exports:
        text = _classic_mode_toml(text)
    tmp_path.mkdir(parents=True, exist_ok=True)
    (tmp_path / "appsec-review.toml").write_text(edit(text) if edit else text, encoding="utf-8")
    shutil.copytree(
        ROOT / "data" / "reference" / "threat-model",
        tmp_path / "data" / "reference" / "threat-model",
        dirs_exist_ok=True,
    )
    shutil.copytree(
        ROOT / "data" / "reference" / "owasp",
        tmp_path / "data" / "reference" / "owasp",
        dirs_exist_ok=True,
    )
    if profile is None:
        return load_config(tmp_path / "appsec-review.toml")
    (tmp_path / "profiles").mkdir(exist_ok=True)
    return load_config(tmp_path / "appsec-review.toml", profile=profile)


def entity(kind: EntityKind, key: str, payload: Mapping[str, Any] | None = None, *, name: str | None = None,
           text: str = "", location: SourceLocation | None = None) -> EntityRecord:
    return EntityRecord(LogicalIdentity.derive(kind, SNAPSHOT, {"fixture": key}), key, name or key, text,
                        payload or {}, location)


def build_unit(points: Sequence[Mapping[str, Any]] = POINTS) -> EntityRecord:
    return entity(EntityKind.BUILD_ACTION, UNIT, {
        "build_unit_id": UNIT, "root": ".", "family": "native", "build_system": "cmake",
        "build_points": list(points)}, name="cmake")


def fixture_calls() -> list[EntityRecord]:
    nodes = []
    for path in sorted(FIXTURE.glob("*.c")):
        data = path.read_bytes()
        digest = hashlib.sha256(data).hexdigest()
        for match in re.finditer(rb"\b(" + "|".join(CALLEES).encode() + rb")\(", data):
            written = match[1].decode()
            line = data.count(b"\n", 0, match.start()) + 1
            location = SourceLocation(SNAPSHOT, path.name, digest, match.start(1), match.end(1), line, line, 1, 1, {},
                                      "fixture", 1.0)
            nodes.append(entity(EntityKind.AST_NODE, f"{path.name}:{match.start()}", {
                "schema": "appsec-review/tree-sitter-normalizer/1", "grammar_native_type": "call_expression",
                "language": "c", "syntax_only": True, "build_unit_id": UNIT,
                "syntax": {"category": "call_expression", "written_name": written, "enclosing_definition": None,
                           "syntactic_qualifiers": [], "resolution": "unresolved"}},
                name="call_expression", text=f"call_expression {written}", location=location))
    assert {node.payload["syntax"]["written_name"] for node in nodes} == set(CALLEES)
    return nodes


class Run:
    def __init__(self, config: Any, run_id: str = RUN_ID) -> None:
        self.config = config
        self.root = config.runtime.runs_dir / run_id
        self.root.mkdir(parents=True, exist_ok=True)
        JobRunner(config)._bind_configuration(self.root, source_fingerprint=SNAPSHOT)
        self.units = 0
        self.pins: dict[str, str] = {}

    def shard(
        self,
        producer: str,
        index: str,
        shard_id: str,
        entities: Sequence[EntityRecord] = (),
        *,
        attempt_id: str = "attempt_0001",
        output_kind: str | None = None,
    ) -> IndexIdentity:
        owner_kind = output_kind or _infer_legacy_shard_owner(producer, index, shard_id)
        fingerprint = hashlib.sha256(f"{producer}/{index}/{shard_id}/{attempt_id}/{len(entities)}".encode()).hexdigest()
        out_dir = self.root / "jobs" / producer / "default" / attempt_id / "out" / owner_kind
        out_dir.mkdir(parents=True, exist_ok=True)
        path = out_dir / f"{shard_id}.sqlite"
        if path.exists():
            unseal_tree(out_dir)
            path.unlink()
        builder = IndexBuilder(path, name=index, fingerprint=fingerprint, target_snapshot=SNAPSHOT, shard_id=shard_id)
        for item in entities:
            builder.add_entity(item)
        builder.add_coverage("fixture", "complete")
        sha = builder.build()
        self.units += 1
        unit = f"{owner_kind}.shard{self.units}"
        return IndexIdentity(
            index,
            "appsec-review/retrieval-index/2",
            sha,
            fingerprint,
            path.relative_to(self.root).as_posix(),
            {"job": producer, "unit": unit},
            (),
            shard_id,
        )

    def accept(
        self,
        producer: str,
        shards: Sequence[IndexIdentity],
        attempt_id: str = "attempt_0001",
        *,
        extra_files: Mapping[tuple[str, str], bytes] | None = None,
    ) -> str:
        attempt_dir = self.root / "jobs" / producer / "default" / attempt_id
        attempt_dir.mkdir(parents=True, exist_ok=True)
        if extra_files:
            for (art_name, rel_name), payload in extra_files.items():
                dest = attempt_dir / "out" / art_name / rel_name
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_bytes(payload)

        outputs: dict[str, Any] = {}
        if shards:
            manifest_art = next(
                (
                    a.name
                    for a in ARTIFACTS_BY_JOB.get(producer, ())
                    if a.kind == "json" and compile_glob(a.pattern).fullmatch("index-manifest.json")
                ),
                "manifests",
            )
            manifest = attempt_dir / "out" / manifest_art / "index-manifest.json"
            write_manifest(
                manifest,
                run_id=self.root.name,
                target_snapshot=SNAPSHOT,
                target_root=self.root.parent / "target",
                indexes=shards,
            )
            m_ref = {
                "path": manifest.relative_to(self.root).as_posix(),
                "sha256": file_sha256(manifest),
                "size_bytes": manifest.stat().st_size,
            }
            outputs["acceptance.publish_handoff"] = {"index_manifest": m_ref}

        atomic_json(attempt_dir / "result.json", {"outputs": outputs})
        (attempt_dir / "gaps.jsonl").write_bytes(b"")
        atomic_json(
            attempt_dir / "status.json",
            {
                "schema": INSTANCE_STATUS_SCHEMA,
                "run_id": self.root.name,
                "job_id": producer,
                "instance": "default",
                "attempt_id": attempt_id,
                "terminal_status": "SUCCEEDED",
                "gap_count": 0,
                "retry_required": False,
                "source_fingerprint": SNAPSHOT,
                "completed_at": "2026-11-12T00:00:00Z",
            },
        )
        flip_current_symlink(self.root / "jobs" / producer / "default", attempt_id)
        acc = accepted_handoff(self.root, producer)
        assert acc is not None
        self.pins[producer] = acc.sha256
        return acc.sha256

    def accept_catalog(self, **entities: Sequence[EntityRecord]) -> str:
        specs = (
            ("analysis", "declarations", "declaration_symbols"),
            ("build", "default", "build_units"),
            ("components", "default", "components"),
            ("documents", "default", "target_documents"),
            ("source", "default", "source_files"),
        )
        return self.accept(
            CATALOG,
            [
                self.shard(CATALOG, index, shard_id, entities.get(index, ()), output_kind=out_kind)
                for index, shard_id, out_kind in specs
            ],
        )

    def accept_syntax(self, nodes: Sequence[EntityRecord], attempt_id: str = "attempt_0001") -> IndexIdentity:
        shard = self.shard(SYNTAX, "analysis", "ts-c", nodes, attempt_id=attempt_id, output_kind="tree_sitter_ast")
        self.accept(SYNTAX, [shard], attempt_id)
        return shard

    def accept_remaining_inputs(self) -> None:
        by_producer: dict[str, list[str]] = {}
        for prod, kind in DECLARED_INPUTS:
            if prod not in self.pins:
                by_producer.setdefault(prod, []).append(kind)
        for producer, kinds in sorted(by_producer.items()):
            arts_by_name = {a.name: a for a in ARTIFACTS_BY_JOB.get(producer, ())}
            shards: list[IndexIdentity] = []
            extra_files: dict[tuple[str, str], bytes] = {}
            for kind in kinds:
                art = arts_by_name[kind]
                if producer == "job_owasp_control_assessment" and kind == "owasp_workbench":
                    doc = {"schema": OWASP_SHARD_SCHEMA, "family": "control-result", "records": []}
                    extra_files[(kind, "control-result/shard-0001.json")] = canonical(doc)
                elif art.kind == "sqlite":
                    idx_name = _DEFAULT_SQLITE_INDEX_BY_ARTIFACT[(producer, kind)]
                    shard_id = f"{kind}-fixture"
                    shards.append(self.shard(producer, idx_name, shard_id, output_kind=kind))
                elif producer == "job_owasp_control_assessment" and kind == "owasp_control_gaps":
                    extra_files[(kind, "control-gaps.json")] = canonical({"gaps": []})
                elif producer == "job_dependency_intelligence" and kind == "native_spdx":
                    extra_files[(kind, "fixture.spdx.json")] = canonical(
                        {"spdxVersion": "SPDX-2.3", "packages": []}
                    )
            self.accept(producer, shards, extra_files=extra_files)

    def run(self, job: Any = None) -> Mapping[str, Any]:
        job = job or build_job()
        inputs = launch_inputs(job, target=self.root.parent / "target", upstream_handoffs=None)
        assert inputs.target_root is None and inputs.source_fingerprint == "none", "accepted evidence only"
        return launch(JobRunner(self.config), job, inputs, run_id=self.root.name)

    def current_attempt_dir(self) -> Path:
        cur = resolve_current_attempt(self.root, JOB_ID, "default")
        assert cur is not None, f"no current attempt for {JOB_ID}"
        return cur

    def status_doc(self) -> dict[str, Any]:
        st = read_instance_status(self.root, JOB_ID, "default")
        assert st is not None
        return dict(st)

    def result_doc(self) -> dict[str, Any]:
        return json.loads((self.current_attempt_dir() / "result.json").read_bytes())

    def unit_result(self, unit_id: str) -> dict[str, Any]:
        return dict(self.result_doc()["outputs"][unit_id])

    def published(self) -> dict[str, Any]:
        def read(identity: Mapping[str, Any]) -> bytes:
            path = self.root / identity["path"]
            data = path.read_bytes()
            assert hashlib.sha256(data).hexdigest() == identity["sha256"] and len(data) == identity["size_bytes"]
            assert cur.resolve() in path.resolve().parents
            return data

        cur = self.current_attempt_dir()
        res_out = self.unit_result(PUBLISH)
        document = json.loads(read(res_out["artifact"]))
        result: dict[str, Any] = {"result.json": document}
        for name, identity in document["artifacts"].items():
            data = read(identity)
            result[name] = json.loads(data) if name.endswith(".json") else data.decode("utf-8")
        return result


def _catalog_run(
    tmp_path: Path,
    run_id: str = RUN_ID,
    *,
    full_exports: bool = False,
    edit: Any = None,
    release: bool = False,
) -> Run:
    config = _config(tmp_path, full_exports=full_exports, edit=edit)
    if release:
        write_release(tmp_path, builtin_registry().job_ids())
    run = Run(config, run_id)
    run.accept_catalog(build=[build_unit()])
    return run


def _fixture_run(
    tmp_path: Path,
    run_id: str = RUN_ID,
    *,
    full_exports: bool = False,
    edit: Any = None,
    release: bool = False,
) -> Run:
    run = _catalog_run(tmp_path, run_id, full_exports=full_exports, edit=edit, release=release)
    run.accept_syntax(fixture_calls())
    return run


def _gap_records(result_doc: Mapping[str, Any]) -> list[tuple[str, dict[str, Any]]]:
    return [
        (unit_id, gap)
        for unit_id, output in sorted(result_doc["outputs"].items())
        for gap in output.get("gaps", ())
    ]


def _sqlite_shard_digests(run_root: Path, *, exclude_job: str | None = None) -> dict[str, str]:
    out: dict[str, str] = {}
    jobs_dir = run_root / "jobs"
    if not jobs_dir.is_dir():
        return out
    for path in sorted(jobs_dir.rglob("*.sqlite")):
        if not path.is_file() or path.is_symlink():
            continue
        rel = path.relative_to(run_root).as_posix()
        if exclude_job and rel.startswith(f"jobs/{exclude_job}/"):
            continue
        out[rel] = file_sha256(path)
    return out


def _normalized(document: Mapping[str, Any]) -> bytes:
    return canonical({**document, "origin": {**document["origin"], "run_id": "-", "attempt_id": "-"}})


def test_run_with_only_the_catalog_completes_with_gaps_and_publishes_an_honest_model(tmp_path: Path) -> None:
    run = _catalog_run(tmp_path)
    outcome = run.run()
    assert outcome["status"]["status"] == "COMPLETED_WITH_GAPS", outcome["status"]
    documents = run.published()
    dfd, model, evidence, result = (
        documents[name] for name in ("dfd.json", "threat-model.json", "evidence.json", "result.json")
    )
    assert [item["schema"] for item in (dfd, model, evidence, result)] == [
        DFD_SCHEMA, THREAT_MODEL_SCHEMA, EVIDENCE_SCHEMA, RESULT_SCHEMA
    ]
    validate_documents(dfd, model, evidence, result)
    origin = dfd["origin"]
    assert (origin["kind"], origin["target_supplied"], origin["producer"], origin["authority"], origin["model"]) == (
        "generated", False, JOB_ID, AUTHORITY, None
    )
    assert (origin["run_id"], origin["attempt_id"], origin["target_snapshot"]) == (RUN_ID, "attempt_0001", SNAPSHOT)
    assert origin["reference_data"] == dict(load_reference(ROOT).sha256s)

    processes = {item["name"]: item for item in dfd["elements"]}
    assert sorted(processes) == ["echo-client", "echo-server"]
    assert all(
        item["kind"] == "process"
        and item["basis"] == "declared"
        and item["name_basis"] == "declared_name"
        and item["attributes"]["built"] is False
        and item["evidence"]
        for item in processes.values()
    )
    assert dfd["flows"] == dfd["boundaries"] == [] and model["threats"] == model["entry_points"] == []
    assert model["actors"] == model["assets"] == model["supplied_documents"] == []
    for process in processes.values():
        kinds = {item["kind"] for item in dfd["unknowns"] if process["id"] in item["subject_ids"]}
        assert {"runtime_role_unknown", "boundary_not_established", "deployment_not_described"} <= kinds
    assert result["counts"]["processes"] == 2 and result["counts"]["flows"] == result["counts"]["threats"] == 0
    assert result["counts"]["gaps"] == len(result["gaps"]) > 0

    unavailable = {gap["scope_id"] for gap in result["gaps"] if gap["code"] == GapCode.INPUT_UNAVAILABLE.value}
    assert unavailable == {producer for producer, _ in BASE_DECLARED_INPUTS if producer != CATALOG} | {
        "job_deployment_inventory"
    }
    assert [gap["reason"] for gap in result["gaps"] if gap["scope_id"] == "job_deployment_inventory"] == [
        DEPLOYMENT_GAP
    ]

    views = {name: text for name, text in documents.items() if not name.endswith(".json")}
    assert sorted(views) == ["views/dfd.dot", "views/dfd.mmd", "views/threat-model.md"]
    assert views["views/dfd.mmd"] == render_mermaid(dfd, Limits())[0]["dfd.mmd"]
    assert views["views/dfd.dot"] == render_dot(dfd, model, Limits())["dfd.dot"]
    assert views["views/threat-model.md"] == render_markdown(dfd, model, result)
    assert "GENERATED by job_threat_model_generation" in views["views/threat-model.md"]

    [published] = job_events(run.root, JOB_ID, "THREAT_MODEL_PUBLISHED")
    expected_counts = {**result["counts"], "observations_indexed": 0}
    assert published["counts"] == expected_counts and published["gap_count"] == len(result["gaps"])
    assert_job_lifecycle(run.root, JOB_ID, terminal="COMPLETED_WITH_GAPS")


def test_every_gap_is_a_producer_gap_record_and_each_is_counted_once(tmp_path: Path) -> None:
    run = _catalog_run(tmp_path, release=True)
    assert run.run()["status"]["status"] == "COMPLETED_WITH_GAPS"
    status_doc = run.status_doc()
    result_doc = run.result_doc()
    assert status_doc["gap_count"] > 1 and status_doc["retry_required"] is False
    job = build_job()
    planner = ResumePlanner(run.config, run.root, tuple(builtin_registry().build_all()), "none")
    assert planner.accepted(job) == ((), "attempt_0001")
    again = JobRunner(run.config).begin_or_reuse_attempt(build_job(), run_id=RUN_ID)
    assert again.get("reused") is True and again["attempt_id"] == "attempt_0001"
    records = _gap_records(result_doc)
    assert records and all(gap["schema"] == GAP_SCHEMA and gap["unit_id"] == unit_id for unit_id, gap in records)
    identities = [gap["gap_id"] for _, gap in records]
    assert len(identities) == len(set(identities)), "no gap is reported by two units"
    assert status_doc["gap_count"] == len(records)

    outputs = result_doc["outputs"]
    assert outputs[PUBLISH]["gaps"] == [] and outputs[PUBLISH]["terminal_status"] == "SUCCEEDED"
    assert run.unit_result(PUBLISH)["joined_gap_count"] == len(records)
    for unit_id, output in outputs.items():
        assert output["terminal_status"] == ("COMPLETED_WITH_GAPS" if output["gaps"] else "SUCCEEDED"), unit_id
    assert [gap["reason"] for gap in outputs[LOAD]["gaps"]] == [DEPLOYMENT_GAP]
    assert outputs[LOAD]["gaps"][0]["retryable"] is False
    joined = run.published()["result.json"]["gaps"]
    assert sorted(gap["gap_id"] for gap in joined) == sorted(identities)
    assert {json.dumps(gap, sort_keys=True) for gap in joined} == {
        json.dumps(gap, sort_keys=True) for _, gap in records
    }

    run.accept_syntax(fixture_calls())
    assert planner.accepted(job)[0] == ("upstream job_tree_sitter_ast current attempt changed",)


def test_input_ledger_lists_every_declared_input_with_its_state(tmp_path: Path) -> None:
    run = _fixture_run(tmp_path)
    assert run.run()["status"]["status"] == "COMPLETED_WITH_GAPS"
    ledger = {(row["producer"], row["output_kind"]): row for row in run.published()["result.json"]["input_ledger"]}
    assert set(ledger) == set(DECLARED_INPUTS) | {("job_deployment_inventory", "deployment_inventory")}
    absent = lambda producer: (  # noqa: E731
        InputState.ABSENT if job_is_enabled(run.config, producer) else InputState.DISABLED
    ).value
    for key, row in ledger.items():
        if key[0] == CATALOG:
            assert (row["state"], row["handoff_sha256"], row["coverage_disposition"]) == (
                "read", run.pins[CATALOG], "complete"
            ), key
        elif key[0] == SYNTAX:
            assert (row["state"], row["handoff_sha256"]) == ("read", run.pins[SYNTAX])
            assert row["records_read"] == len(fixture_calls())
        elif key[0] == "job_deployment_inventory":
            assert (row["state"], row["handoff_sha256"], row["records_read"]) == ("not_registered", None, 0)
        else:
            assert (row["state"], row["handoff_sha256"], row["records_read"]) == (absent(key[0]), None, 0), key
    assert ledger[(CATALOG, "build_units")]["records_read"] == 1
    claim = json.loads((run.current_attempt_dir() / "claim.json").read_bytes())
    assert claim["upstream_attempts"][CATALOG] == {"default": "attempt_0001"}
    assert claim["upstream_attempts"][SYNTAX] == {"default": "attempt_0001"}
    assert claim["upstream_attempts"]["job_code_graph_index"] == {}
    assert claim["target_root"] is None


def test_undeclared_upstream_read_fails_the_unit(tmp_path: Path) -> None:
    run = _catalog_run(tmp_path)
    coverage = run.shard(
        SYNTAX,
        "analysis",
        "tree-sitter-coverage-attempt_0001",
        fixture_calls()[:1],
        output_kind="tree_sitter_coverage",
    )
    run.accept(SYNTAX, [run.shard(SYNTAX, "analysis", "ts-c", fixture_calls(), output_kind="tree_sitter_ast"), coverage])
    undeclared = (SYNTAX, "tree_sitter_coverage")
    seen: dict[str, Any] = {}

    def probe(unit):
        declared = IndexEvidenceView(unit.job.run_root)
        with pytest.raises(ValueError, match="undeclared threat-model input"):
            declared.entities(*undeclared, "ast_node", limit=5)
        with pytest.raises(ValueError, match="undeclared threat-model input"):
            declared.input_status("job_inference_review", "review_findings")
        seen["declared"] = len(declared.entities(SYNTAX, "tree_sitter_ast", "ast_node", limit=50).records)
        raise RuntimeError(f"undeclared upstream read blocked for {undeclared[0]}/{undeclared[1]}")

    real = build_job()
    units = (Unit(LOAD, probe), *real.units[1:])
    with pytest.raises(Exception):
        run.run(replace(real, units=units, handler=UnitExecutor(units).execute))
    assert seen == {"declared": len(fixture_calls())}
    attempt = run.root / "jobs" / JOB_ID / "default" / "attempt_0001"
    receipt = json.loads((unit_step_dir(attempt, LOAD) / "status.json").read_bytes())
    assert receipt["status"] == "FAILED" and receipt["error"]["type"] != "AssertionError", receipt["error"]
    assert "tree_sitter_coverage" in receipt["error"]["message"] or "undeclared" in receipt["error"]["message"]
    assert resolve_current_attempt(run.root, JOB_ID, "default") is None
    assert_job_lifecycle(run.root, JOB_ID, terminal="FAILED")


def test_changed_upstream_bytes_are_refused(tmp_path: Path) -> None:
    run = Run(_config(tmp_path))
    run.accept_catalog(build=[build_unit()])
    shard = run.accept_syntax(fixture_calls())
    runner, job = JobRunner(run.config), build_job()
    claim = runner.begin_attempt(job, run_id=RUN_ID)
    path = run.root / shard.relative_path
    path.chmod(0o644)
    path.write_bytes(path.read_bytes() + b"\0")
    with pytest.raises(Exception, match="integrity|sha256|digest|mismatch"):
        complete(runner, job, claim)
    assert resolve_current_attempt(run.root, JOB_ID, "default") is None
    attempt = run.root / "jobs" / JOB_ID / "default" / "attempt_0001"
    receipts = [json.loads((unit_step_dir(attempt, u.unit_id) / "status.json").read_bytes()) for u in job.units if (unit_step_dir(attempt, u.unit_id) / "status.json").is_file()]
    failed = [receipt for receipt in receipts if receipt["status"] == "FAILED"]
    assert [receipt["unit_id"] for receipt in failed] == [INTERACTIONS], receipts
    assert any(tok in failed[0]["error"]["message"].lower() for tok in ("integrity", "sha256", "digest", "mismatch"))
    assert failed[0]["error"]["type"] != ThreatModelGenerationFailed.__name__
    assert not (attempt / "out" / THREAT_MODEL_DOCUMENTS.name / "result.json").exists()
    write_run_metrics(run.root)
    assert_job_lifecycle(run.root, JOB_ID, terminal="FAILED")


def test_outputs_match_the_dataset_declarations_and_nothing_lands_in_any_index(tmp_path: Path) -> None:
    run = _fixture_run(tmp_path, full_exports=True, release=True)
    before = _sqlite_shard_digests(run.root, exclude_job=JOB_ID)
    assert any("/target_documents/" in path for path in before), "the fixture run has a documents index"
    assert run.run()["status"]["status"] == "COMPLETED_WITH_GAPS"
    assert _sqlite_shard_digests(run.root, exclude_job=JOB_ID) == before, (
        "no upstream shard is written or changed, documents included"
    )

    assert PRODUCES == (
        GENERATED_DFD,
        GENERATED_THREAT_MODEL,
        GENERATED_MODEL_EVIDENCE,
        GENERATED_MODEL_VIEWS,
        GENERATED_TM7,
        GENERATED_OTM,
        GENERATED_THREAT_SARIF,
        THREAT_MODEL_DOCUMENTS,
        THREAT_MODEL_OBSERVATIONS,
    )
    assert len(CONSUMES) == len(DECLARED_INPUTS)

    cur = run.current_attempt_dir()
    out_root = cur / "out"
    produced_dirs = {p.name for p in out_root.iterdir() if p.is_dir() and any(p.rglob("*"))}
    assert produced_dirs == {a.name for a in PRODUCES}

    assert (out_root / GENERATED_DFD.name / "dfd.json").is_file()
    assert (out_root / GENERATED_THREAT_MODEL.name / "threat-model.json").is_file()
    assert (out_root / GENERATED_MODEL_EVIDENCE.name / "evidence.json").is_file()
    assert (out_root / THREAT_MODEL_DOCUMENTS.name / "result.json").is_file()
    assert (out_root / GENERATED_MODEL_VIEWS.name / "dfd.mmd").is_file()
    assert (out_root / GENERATED_MODEL_VIEWS.name / "threat-model.md").is_file()
    assert (out_root / GENERATED_TM7.name / "threat-model.tm7").is_file()
    assert (out_root / GENERATED_OTM.name / "threat-model.otm.json").is_file()
    assert (out_root / GENERATED_THREAT_SARIF.name / "threat-model.sarif.json").is_file()
    assert list((out_root / THREAT_MODEL_OBSERVATIONS.name).glob("*.sqlite"))

    all_jobs = builtin_registry().build_all()
    all_steps = {j.job_id: [u.unit_id.split(".")[0] for u in j.units] for j in all_jobs}
    all_decls = {j.job_id: j.produces for j in all_jobs}
    inventory = build_inventory(
        InventoryInputs(
            run_root=run.root,
            run_id=RUN_ID,
            target_snapshot=SNAPSHOT,
            job_steps={JOB_ID: all_steps[JOB_ID]},
            declarations={JOB_ID: PRODUCES},
            handoffs={JOB_ID: accepted_handoff(run.root, JOB_ID)},
            artifacts={JOB_ID: PRODUCES},
            file_job_steps=all_steps,
            file_declarations=all_decls,
        )
    )
    assert inventory["audit"]["status"] == "PASSED", inventory["audit"]["violations"]
    assert any(row["job_id"] == JOB_ID for row in inventory["rows"])


def test_second_run_with_unchanged_inputs_is_reused_and_a_changed_input_reruns(tmp_path: Path) -> None:
    config = _config(tmp_path)
    write_release(tmp_path, builtin_registry().job_ids())
    run = Run(config)
    run.accept_catalog(build=[build_unit()])
    run.accept_syntax(fixture_calls())
    run.accept_remaining_inputs()
    assert set(run.pins) == {producer for producer, _ in DECLARED_INPUTS}
    runner, job = JobRunner(run.config), build_job()
    planner = ResumePlanner(run.config, run.root, tuple(builtin_registry().build_all()), "none")
    first = runner.begin_or_reuse_attempt(job, run_id=RUN_ID)
    assert not first.get("reused")
    assert complete(runner, job, first)["status"]["status"] == "COMPLETED_WITH_GAPS"
    accepted_status = run.status_doc()
    result = run.published()["result.json"]
    states = {(row["producer"], row["output_kind"]): row["state"] for row in result["input_ledger"]}
    assert {states[key] for key in DECLARED_INPUTS} == {"read"}
    assert [gap["scope_id"] for gap in result["gaps"] if gap["code"] == GapCode.INPUT_UNAVAILABLE.value] == [
        "job_deployment_inventory"
    ]
    assert accepted_status["retry_required"] is False

    assert planner.accepted(job) == ((), "attempt_0001")
    again = runner.begin_or_reuse_attempt(build_job(), run_id=RUN_ID)
    assert again.get("reused") is True and again["attempt_id"] == "attempt_0001"
    inst_dir = run.root / "jobs" / JOB_ID / "default"
    assert sorted(p.name for p in inst_dir.iterdir() if p.name.startswith("attempt_")) == ["attempt_0001"]
    write_run_metrics(run.root)
    assert_job_lifecycle(run.root, JOB_ID, terminal="COMPLETED_WITH_GAPS")

    run.accept_syntax(fixture_calls()[:-1], "attempt_0002")
    assert current_instance_attempts(run.root, SYNTAX) == {"default": "attempt_0002"}
    assert planner.accepted(job)[0] == ("upstream job_tree_sitter_ast current attempt changed",)
    changed = runner.begin_or_reuse_attempt(build_job(), run_id=RUN_ID)
    assert not changed.get("reused") and changed["attempt_id"] == "attempt_0002"
    assert changed["upstream_attempts"][SYNTAX] == {"default": "attempt_0002"}
    assert changed["unit_ids"] == [unit.unit_id for unit in job.units]
    assert resolve_current_attempt(run.root, JOB_ID, "default") == inst_dir / "attempt_0001", (
        "the current pointer moves only when the new attempt finalizes"
    )


def test_fixture_client_server_target_yields_a_resolving_dfd(tmp_path: Path) -> None:
    run = _fixture_run(tmp_path / "first")
    assert run.run()["status"]["status"] == "COMPLETED_WITH_GAPS"
    documents = run.published()
    dfd, model, evidence, result = (
        documents[name] for name in ("dfd.json", "threat-model.json", "evidence.json", "result.json")
    )
    validate_documents(dfd, model, evidence, result)

    view = IndexEvidenceView(run.root, run.pins)
    references = [evidence_ref_from_plain(item) for item in evidence["references"]]
    assert references and all(view.resolves(item) for item in references)
    cited = {
        item["ref"]
        for records in (
            dfd["elements"],
            dfd["flows"],
            dfd["boundaries"],
            model["entry_points"],
            model["actors"],
            model["threats"],
        )
        for record in records
        for item in record["evidence"]
    }
    assert cited == {item.ref for item in references}
    located = [item.locator for item in references if item.locator]
    hashes = {path.name: hashlib.sha256(path.read_bytes()).hexdigest() for path in FIXTURE.glob("*.c")}
    assert located and all(
        locator.split(":", 1)[0] in hashes and locator.endswith("@" + hashes[locator.split(":", 1)[0]])
        for locator in located
    ), "locators name the fixture's real files and bytes"

    names = {item["id"]: item["name"] for item in dfd["elements"] if item["kind"] == "process"}
    assert sorted(names.values()) == ["echo-client", "echo-server"]
    network = [item for item in dfd["boundaries"] if item["kind"] == "network"]
    assert network and {names[member] for item in network for member in item["inside"]} == {
        "echo-client", "echo-server"
    }
    by_process: dict[str, set[str]] = {}
    for flow in dfd["flows"]:
        process = flow["source"] if flow["source"] in names else flow["target"]
        by_process.setdefault(names[process], set()).add(flow["interaction"])
        assert flow["basis"] == "observed_syntax" and flow["attributes"]["ownership"] == "source_path"
    assert by_process == {
        "echo-server": {"network_listen", "network_receive", "file_read"},
        "echo-client": {"network_connect", "network_receive"},
    }
    assert model["threats"] and all(
        item["state"] == "candidate" and item["mitigation"]["state"] == "not_examined"
        for item in model["threats"]
    )
    assert {item["interaction"] for item in model["entry_points"]} == {
        "network_listen", "network_receive", "file_read"
    }

    fresh = {f"views/{name}": text for name, text in render_mermaid(dfd, Limits())[0].items()}
    fresh.update({f"views/{name}": text for name, text in render_dot(dfd, model, Limits()).items()})
    fresh["views/threat-model.md"] = render_markdown(dfd, model, result)
    assert {name: text for name, text in documents.items() if name.startswith("views/")} == fresh
    assert all(f"run: {RUN_ID}" in text for name, text in fresh.items() if not name.endswith(".dot"))

    other = _fixture_run(tmp_path / "second", "2026-11-12-0002")
    assert other.run()["status"]["status"] == "COMPLETED_WITH_GAPS"
    again = other.published()
    assert again["dfd.json"]["origin"]["run_id"] == "2026-11-12-0002" != dfd["origin"]["run_id"]
    for name in ("dfd.json", "threat-model.json", "evidence.json"):
        assert _normalized(again[name]) == _normalized(documents[name]), name
    assert again["result.json"]["counts"] == result["counts"]
    assert [gap["gap_id"] for gap in again["result.json"]["gaps"]] == [gap["gap_id"] for gap in result["gaps"]]
    strip = lambda rows: [{**row, "handoff_sha256": None} for row in rows]  # noqa: E731
    assert strip(again["result.json"]["input_ledger"]) == strip(result["input_ledger"])
    body = lambda text: [  # noqa: E731
        line for line in text.splitlines() if not line.startswith(("%% run: ", "%% source-sha256: "))
    ]
    assert body(again["views/dfd.mmd"]) == body(documents["views/dfd.mmd"]), "the diagram does not depend on the run"


def test_render_bound_reached_is_a_truncated_gap_and_each_process_gets_its_own_diagram(tmp_path: Path) -> None:
    run = _fixture_run(tmp_path, edit=lambda text: text.replace("max_render_nodes = 240\n", "max_render_nodes = 2\n"))
    assert run.config.jobs[JOB_ID].typed_settings.limits.max_render_nodes == 2
    assert run.run()["status"]["status"] == "COMPLETED_WITH_GAPS"
    result_doc, documents = run.result_doc(), run.published()
    [gap] = result_doc["outputs"][RENDER]["gaps"]
    assert (gap["code"], gap["scope_id"], gap["unit_id"]) == (
        GapCode.TRUNCATED.value, "publication.max_render_nodes", RENDER
    )
    assert result_doc["outputs"][RENDER]["terminal_status"] == "COMPLETED_WITH_GAPS"
    dfd, model, result = documents["dfd.json"], documents["threat-model.json"], documents["result.json"]
    assert gap["gap_id"] in {item["gap_id"] for item in result["gaps"]}
    fresh, truncated = render_mermaid(dfd, Limits(max_render_nodes=2))
    dot_views = render_dot(dfd, model, Limits(max_render_nodes=2))
    views = {name: text for name, text in documents.items() if name.startswith("views/")}
    assert truncated and views == {
        **{f"views/{name}": text for name, text in fresh.items()},
        **{f"views/{name}": text for name, text in dot_views.items()},
        "views/threat-model.md": render_markdown(dfd, model, result),
    }
    processes = [item["id"] for item in dfd["elements"] if item["kind"] == "process"]
    assert sorted(p for p in views if not p.endswith(".dot")) == sorted([
        "views/dfd.mmd",
        "views/threat-model.md",
        *(f"views/dfd-{identity.replace(':', '-')}.mmd" for identity in processes),
    ])
    assert "publication.max_render_nodes" in views["views/threat-model.md"]


def test_redacted_names_reach_the_published_model_identified_by_record(tmp_path: Path) -> None:
    run = Run(_config(tmp_path))
    points = [
        {**POINTS[0], "name": "<redacted>", "sources": ["server.c", "<redacted>"]},
        {**POINTS[1], "name": "<redacted>"},
    ]
    run.accept_catalog(build=[build_unit(points)])
    assert run.run()["status"]["status"] == "COMPLETED_WITH_GAPS"
    result_doc, documents = run.result_doc(), run.published()
    processes = [item for item in documents["dfd.json"]["elements"] if item["kind"] == "process"]
    assert [item["name"] for item in processes] == ["redacted-name"] * 2 and len({item["id"] for item in processes}) == 2
    [gap] = [gap for gap in result_doc["outputs"][STRUCTURE]["gaps"] if gap["scope_id"] == "structure.redacted"]
    assert gap["code"] == GapCode.PROVENANCE_UNAVAILABLE.value and gap["reason"].startswith("3 names or paths ")
    assert gap["gap_id"] in {item["gap_id"] for item in documents["result.json"]["gaps"]}
    assert "<redacted>" not in json.dumps(documents["dfd.json"]) and "redacted-name" in documents["views/dfd.mmd"]
    assert result_doc["outputs"][INTERACTIONS]["terminal_status"] == "COMPLETED_WITH_GAPS"
    assert result_doc["outputs"][RENDER]["gaps"] == []
