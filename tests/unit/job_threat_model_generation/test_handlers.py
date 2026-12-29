"""Code-level unit handler and fail-closed validation tests for job_threat_model_generation."""
from __future__ import annotations

from dataclasses import asdict, replace
import hashlib
import json
import os
from pathlib import Path
import shutil
import sqlite3
from types import MappingProxyType
from typing import Any, Mapping, Sequence

import pytest

from appsec_review.config import JobConfig, load_config
from appsec_review.indexing.store import accepted_handoff
from appsec_review.interchange import GAP_SCHEMA, GapCode
from appsec_review.jobs.bound_artifacts import artifact_ref
from appsec_review.jobs.job_threat_model_generation import JOB_ID, build_job
from appsec_review.jobs.job_threat_model_generation import job as tm_job
from appsec_review.jobs.job_threat_model_generation.job import (
    ASSEMBLY,
    CONSUMES,
    DECLARATIONS,
    DEPLOYMENT_GAP,
    EXPORT_DIRECTORY,
    INTERACTIONS,
    LOAD,
    PIECES,
    PRODUCES,
    PUBLISH,
    RENDER,
    RESOLVE,
    STRUCTURE,
    THREATS,
    ThreatModelGenerationFailed,
)
from appsec_review.observability import EventLog
from appsec_review.retrieval import (
    EntityKind,
    EntityRecord,
    IndexBuilder,
    IndexIdentity,
    LogicalIdentity,
    SourceLocation,
    write_manifest,
)
from appsec_review.retrieval.index import load_verified_manifest
from appsec_review.runtime import JobContext, job_is_enabled
from appsec_review.runtime.artifacts import unit_step_dir
from appsec_review.runtime.units import UnitContext
from appsec_review.storage import atomic_json, file_sha256
from appsec_review.threat_model.codec import evidence_ref_from_plain
from appsec_review.threat_model.contract import (
    AUTHORITY,
    DFD_SCHEMA,
    EVIDENCE_SCHEMA,
    RESULT_SCHEMA,
    THREAT_MODEL_SCHEMA,
    Limits,
)
from appsec_review.threat_model.documents import Documents
from appsec_review.threat_model.index_view import (
    DECLARED_INPUTS,
    IndexEvidenceView,
    UpstreamIntegrityError,
)
from appsec_review.threat_model.reference import load_reference
from appsec_review.threat_model.render import render_markdown, render_mermaid
from appsec_review.threat_model.validate import validate_documents
from tests.handoff_fixture import write_fixture_handoff
from tests.threat_model_support import with_socket_arguments

ROOT = Path(__file__).resolve().parents[3]
RUN_ID = "2026-11-15-0036"
ATTEMPT_ID = "attempt_0001"
SNAPSHOT = "target-sha256:" + "7" * 64
CATALOG = "job_target_catalog"
SYNTAX = "job_tree_sitter_ast"
BUILD_UNIT = "native-cmake-0001"

SERVER_C = b"int main(void) { int s = listen(0, 1); int c = accept(s, 0, 0); recv(c, 0, 0, 0); fopen(\"cfg\", \"r\"); }\n"
CLIENT_C = b"int main(void) { connect(0, 0, 0); recv(0, 0, 0, 0); }\n"
POINTS = [
    {"name": "echo-server", "kind": "executable", "evidence": "CMakeLists.txt:4", "sources": ["server.c"],
     "include_dirs": []},
    {"name": "echo-client", "kind": "executable", "evidence": "CMakeLists.txt:5", "sources": ["client.c"],
     "include_dirs": []},
]


@pytest.fixture(autouse=True)
def _no_disk_flush(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(os, "fsync", lambda descriptor: None)


def _job_config(*, max_render_nodes: int | None = None, overrides: Mapping[str, Any] | None = None) -> JobConfig:
    from appsec_review.config.loader import parse_threat_model_settings

    base = load_config(ROOT / "appsec-review.toml").jobs[JOB_ID]
    settings = dict(base.settings)
    settings["enabled"] = True
    if max_render_nodes is not None:
        settings["max_render_nodes"] = max_render_nodes
    if overrides:
        settings.update(overrides)
    typed = parse_threat_model_settings(settings)
    return replace(base, settings=settings, typed_settings=typed)


def _entity(
    kind: EntityKind,
    key: str,
    payload: Mapping[str, Any] | None = None,
    *,
    name: str | None = None,
    text: str = "",
    location: SourceLocation | None = None,
) -> EntityRecord:
    return EntityRecord(
        LogicalIdentity.derive(kind, SNAPSHOT, {"unit": key}),
        key,
        name or key,
        text,
        payload or {},
        location,
    )


def _build_unit(points: Sequence[Mapping[str, Any]] = POINTS) -> EntityRecord:
    return _entity(
        EntityKind.BUILD_ACTION,
        BUILD_UNIT,
        {
            "build_unit_id": BUILD_UNIT,
            "root": ".",
            "family": "native",
            "build_system": "cmake",
            "build_points": list(points),
        },
        name="cmake",
    )


def _syntax_calls() -> list[EntityRecord]:
    sources = (
        ("server.c", SERVER_C, ("listen", "accept", "recv", "fopen")),
        ("client.c", CLIENT_C, ("connect", "recv")),
    )
    nodes: list[EntityRecord] = []
    for filename, data, callees in sources:
        digest = hashlib.sha256(data).hexdigest()
        for index, callee in enumerate(callees, start=1):
            start = data.index(callee.encode("ascii"))
            location = SourceLocation(
                SNAPSHOT, filename, digest, start, start + len(callee), 1, 1,
                start + 1, start + len(callee) + 1, {}, "unit", 1.0,
            )
            nodes.append(
                _entity(
                    EntityKind.AST_NODE,
                    f"{filename}:{index}:{callee}",
                    {
                        "schema": "appsec-review/tree-sitter-normalizer/1",
                        "grammar_native_type": "call_expression",
                        "language": "c",
                        "syntax_only": True,
                        "build_unit_id": BUILD_UNIT,
                        "syntax": {
                            "category": "call_expression",
                            "written_name": callee,
                            "enclosing_definition": None,
                            "syntactic_qualifiers": [],
                            "resolution": "unresolved",
                        },
                    },
                    name="call_expression",
                    text=f"call_expression {callee}",
                    location=location,
                )
            )
    return nodes


class SyntheticAttempt:
    """Minimal synthetic run directory + JobContext with zero JobRunner involvement."""

    def __init__(
        self,
        tmp_path: Path,
        *,
        repo_root: Path = ROOT,
        snapshot: str | None = SNAPSHOT,
        max_render_nodes: int | None = None,
        overrides: Mapping[str, Any] | None = None,
    ) -> None:
        self.repo_root = repo_root
        self.run_root = tmp_path / "runs" / RUN_ID
        self.attempt_root = self.run_root / "jobs" / JOB_ID / "default" / ATTEMPT_ID
        self.attempt_root.mkdir(parents=True, exist_ok=True)
        self.pins: dict[str, str] = {}
        self._shard_seq = 0
        self._snapshot = snapshot
        self._job_config = _job_config(max_render_nodes=max_render_nodes, overrides=overrides)

    def shard(
        self,
        producer: str,
        index: str,
        shard_id: str,
        entities: Sequence[EntityRecord] = (),
    ) -> IndexIdentity:
        self._shard_seq += 1
        fingerprint = hashlib.sha256(f"{producer}/{index}/{shard_id}/{self._shard_seq}".encode()).hexdigest()
        path = self.run_root / "data" / "indices" / index / f"{producer}-{shard_id}-{fingerprint[:8]}.sqlite"
        builder = IndexBuilder(path, name=index, fingerprint=fingerprint, target_snapshot=SNAPSHOT, shard_id=shard_id)
        records, relations = with_socket_arguments(entities)
        for item in records:
            builder.add_entity(item)
        for relation in relations:
            builder.add_relation(relation)
        builder.add_coverage("unit", "complete")
        unit = f"indexing.shard{self._shard_seq}"
        return IndexIdentity(
            index,
            "appsec-review/retrieval-index/2",
            builder.build(),
            fingerprint,
            path.relative_to(self.run_root).as_posix(),
            {"job": producer, "unit": unit},
            (),
            shard_id,
        )

    def accept(self, producer: str, shards: Sequence[IndexIdentity], attempt_id: str = "attempt_0001") -> str:
        outputs = {
            item.producer["unit"]: {
                "index_identity": asdict(item),
            }
            for item in shards
        }
        handoff_stub = self.run_root / "fixture_handoffs" / f"{producer}.json"
        write_fixture_handoff(
            self.run_root,
            handoff_stub,
            {
                "job_id": producer,
                "source_fingerprint": SNAPSHOT,
                "outputs": outputs,
                "artifacts": [
                    artifact_ref(self.run_root, self.run_root / item.relative_path)
                    for item in shards
                ],
            },
            target_snapshot=SNAPSHOT,
        )
        accepted = accepted_handoff(self.run_root, producer)
        assert accepted is not None
        self.pins[producer] = accepted.sha256
        return accepted.sha256

    def accept_artifacts(
        self,
        producer: str,
        paths: Sequence[Path],
        *,
        unit: str = "publication.publish",
    ) -> str:
        handoff_stub = self.run_root / "fixture_handoffs" / f"{producer}.json"
        write_fixture_handoff(
            self.run_root,
            handoff_stub,
            {
                "job_id": producer,
                "source_fingerprint": SNAPSHOT,
                "outputs": {unit: {"terminal_status": "SUCCEEDED"}},
                "artifacts": [artifact_ref(self.run_root, item) for item in paths],
            },
            target_snapshot=SNAPSHOT,
        )
        if producer == "job_owasp_control_assessment":
            current_dir = (self.run_root / "jobs" / producer / "default" / "current").resolve()
            current_dir.chmod(0o755)
            out_dir = current_dir / "out"
            out_dir.mkdir(exist_ok=True)
            out_dir.chmod(0o755)
            wb_dir = out_dir / "owasp_workbench" / "control-result"
            wb_dir.mkdir(parents=True, exist_ok=True)
            for src in paths:
                shutil.copy2(src, wb_dir / src.name)
        accepted = accepted_handoff(self.run_root, producer)
        assert accepted is not None
        self.pins[producer] = accepted.sha256
        return accepted.sha256

    def accept_catalog(self, points: Sequence[Mapping[str, Any]] = POINTS) -> str:
        return self.accept(
            CATALOG,
            [
                self.shard(CATALOG, index, "default", [_build_unit(points)] if index == "build" else ())
                for index in ("analysis", "build", "components", "documents", "source")
            ],
        )

    def accept_syntax(self, nodes: Sequence[EntityRecord] | None = None) -> IndexIdentity:
        shard = self.shard(SYNTAX, "analysis", "ts-c", _syntax_calls() if nodes is None else nodes)
        self.accept(SYNTAX, [shard])
        return shard

    def job_context(self) -> JobContext:
        return JobContext(
            run_id=RUN_ID,
            attempt_id=ATTEMPT_ID,
            trigger="unit",
            repository_root=self.repo_root,
            run_root=self.run_root,
            attempt_root=self.attempt_root,
            metadata_root=self.run_root / "metadata",
            orchestration={"driver": "unit"},
            config=self._job_config,
            events=EventLog(self.attempt_root / "logs" / "events.jsonl"),
            evidence_target_snapshot=self._snapshot,
            produces=PRODUCES,
            consumes=CONSUMES,
        )

    def unit_context(self, unit_id: str, outputs: Mapping[str, Mapping[str, Any]] | None = None) -> UnitContext:
        step_id, task_id = unit_id.split(".")
        unit_root = unit_step_dir(self.attempt_root, unit_id)
        unit_root.mkdir(parents=True, exist_ok=True)
        return UnitContext(
            job=self.job_context(),
            unit_id=unit_id,
            step_id=step_id,
            task_id=task_id,
            unit_root=unit_root,
            outputs=MappingProxyType(dict(outputs or {})),
        )


def _handlers():
    job = build_job()
    return job, {unit.unit_id: unit.handler for unit in job.units}


def test_execute_all_units_publishes_validated_documents_and_resolving_views(tmp_path: Path) -> None:
    attempt = SyntheticAttempt(tmp_path)
    attempt.accept_catalog()
    attempt.accept_syntax()
    before_upstream = {
        p.relative_to(attempt.run_root).as_posix(): file_sha256(p)
        for producer in (CATALOG, SYNTAX)
        for p in sorted((attempt.run_root / "jobs" / producer).rglob("*"))
        if p.is_file() and not p.is_symlink()
    }

    job = build_job()
    ctx = attempt.job_context()
    execution = job.handler(ctx)
    outputs = execution["outputs"]
    assert set(outputs) == {
        LOAD, STRUCTURE, INTERACTIONS, DECLARATIONS, ASSEMBLY, PIECES, THREATS, RESOLVE, RENDER, PUBLISH,
    }
    assert outputs[PUBLISH]["terminal_status"] == "SUCCEEDED" and outputs[PUBLISH]["gaps"] == []
    assert outputs[RENDER]["terminal_status"] == "SUCCEEDED" and outputs[RENDER]["gaps"] == []
    assert outputs[LOAD]["terminal_status"] == "SUCCEEDED" and outputs[LOAD]["gaps"] == []

    all_unit_gaps = [gap for _uid, out in outputs.items() for gap in out["gaps"]]
    assert all(gap["schema"] == GAP_SCHEMA for gap in all_unit_gaps)
    assert len({gap["gap_id"] for gap in all_unit_gaps}) == len(all_unit_gaps) == outputs[PUBLISH]["joined_gap_count"]

    out = attempt.attempt_root / "out"
    dfd = json.loads((out / "generated_dfd" / "dfd.json").read_bytes())
    model = json.loads((out / "generated_threat_model" / "threat-model.json").read_bytes())
    evidence = json.loads((out / "generated_model_evidence" / "evidence.json").read_bytes())
    result = json.loads((out / "threat_model_documents" / "result.json").read_bytes())
    assert [doc["schema"] for doc in (dfd, model, evidence, result)] == [
        DFD_SCHEMA, THREAT_MODEL_SCHEMA, EVIDENCE_SCHEMA, RESULT_SCHEMA,
    ]
    validate_documents(dfd, model, evidence, result)
    assert (dfd["origin"]["producer"], dfd["origin"]["authority"], dfd["origin"]["target_supplied"]) == (
        JOB_ID, AUTHORITY, False,
    )
    assert dfd["origin"]["reference_data"] == dict(load_reference(ROOT).sha256s)
    assert dfd["origin"]["settings_sha256"] == ctx.config.typed_settings.settings_sha256
    assert len(model["roles"]) >= 2 and len(model["assumptions"]) >= 3
    assert any(not t["flow_ids"] for t in model["threats"])

    tm7_path = out / "generated_tm7" / "threat-model.tm7"
    otm_path = out / "generated_otm" / "threat-model.otm.json"
    sarif_path = out / "generated_sarif" / "threat-model.sarif.json"
    svg_path = out / "generated_model_views" / "dfd.svg"
    dot_path = out / "generated_model_views" / "dfd.dot"
    assert tm7_path.is_file() and "<ThreatModel" in tm7_path.read_text(encoding="utf-8")
    otm_doc = json.loads(otm_path.read_bytes())
    assert otm_doc["otmVersion"] == "0.2.0" and otm_doc["threats"]
    sarif_doc = json.loads(sarif_path.read_bytes())
    assert sarif_doc["version"] == "2.1.0" and len(sarif_doc["runs"][0]["results"]) == len(model["threats"])
    assert svg_path.is_file() is ctx.config.typed_settings.emit_svg
    assert dot_path.is_file() and "digraph" in dot_path.read_text(encoding="utf-8")
    assert result["artifacts"][f"{EXPORT_DIRECTORY}/threat-model.tm7"]["sha256"] == file_sha256(tm7_path)
    assert result["artifacts"][f"{EXPORT_DIRECTORY}/threat-model.otm.json"]["sha256"] == file_sha256(otm_path)
    assert result["artifacts"][f"{EXPORT_DIRECTORY}/threat-model.sarif.json"]["sha256"] == file_sha256(sarif_path)

    assert model["pieces"] and result["counts"]["pieces"] == len(model["pieces"])
    for piece_summary in model["pieces"]:
        slug = piece_summary["slug"]
        p_dfd = json.loads((out / "generated_dfd" / "pieces" / slug / "dfd.json").read_bytes())
        p_model = json.loads((out / "generated_threat_model" / "pieces" / slug / "threat-model.json").read_bytes())
        p_ev = json.loads((out / "generated_model_evidence" / "pieces" / slug / "evidence.json").read_bytes())
        p_res = json.loads((out / "threat_model_documents" / "pieces" / slug / "result.json").read_bytes())
        validate_documents(p_dfd, p_model, p_ev, p_res)
        assert (out / "generated_model_views" / "pieces" / f"{slug}.svg").is_file() is ctx.config.typed_settings.emit_svg
        assert (out / "generated_model_views" / "pieces" / f"{slug}.md").is_file()

    ledger = {(row["producer"], row["output_kind"]): row["state"] for row in result["input_ledger"]}
    assert set(ledger) == set(DECLARED_INPUTS) | {("job_deployment_inventory", "deployment_inventory")}
    assert ledger[(CATALOG, "build_units")] == "read"
    assert ledger[(SYNTAX, "tree_sitter_ast")] == "read"
    cfg = load_config(ROOT / "appsec-review.toml")
    expected_cpp = "absent" if job_is_enabled(cfg, "job_cpp_compiled_analysis") else "disabled"
    assert ledger[("job_cpp_compiled_analysis", "cpp_build_graph")] == expected_cpp
    assert ledger[("job_language_build", "build_actions")] == "absent"
    assert ledger[("job_deployment_inventory", "deployment_inventory")] == "not_registered"

    view = IndexEvidenceView(attempt.run_root, attempt.pins)
    refs = [evidence_ref_from_plain(item) for item in evidence["references"]]
    assert refs and all(view.resolves(item) for item in refs)

    mmd_text = (out / "generated_model_views" / "dfd.mmd").read_text(encoding="utf-8")
    md_text = (out / "generated_model_views" / "threat-model.md").read_text(encoding="utf-8")
    assert mmd_text == render_mermaid(dfd, Limits())[0]["dfd.mmd"]
    assert md_text == render_markdown(dfd, model, result)

    after_upstream = {
        p.relative_to(attempt.run_root).as_posix(): file_sha256(p)
        for producer in (CATALOG, SYNTAX)
        for p in sorted((attempt.run_root / "jobs" / producer).rglob("*"))
        if p.is_file() and not p.is_symlink()
    }
    assert after_upstream == before_upstream

    manifest_ref = outputs[PUBLISH]["index_manifest"]
    shard_identity = outputs[PUBLISH]["index_identity"]
    assert shard_identity["shard_id"] == "threat-model-stride"
    assert shard_identity["name"] == "observations"
    assert shard_identity["relative_path"].startswith(
        f"jobs/{JOB_ID}/default/{ATTEMPT_ID}/out/threat_model_observations/"
    )

    verified_doc, _ = load_verified_manifest(
        attempt.run_root,
        attempt.run_root / manifest_ref["path"],
        manifest_ref["sha256"],
    )
    assert any(item["shard_id"] == "threat-model-stride" for item in verified_doc["indexes"])
    with sqlite3.connect(attempt.run_root / shard_identity["relative_path"]) as conn:
        obs_rows = conn.execute(
            "SELECT payload_json FROM entities WHERE kind = ?",
            (EntityKind.TOOL_OBSERVATION.value,),
        ).fetchall()
    assert len(obs_rows) == len(model["threats"]) == outputs[PUBLISH]["counts"]["observations_indexed"]
    for (raw_payload,) in obs_rows:
        parsed_payload = json.loads(raw_payload)
        assert parsed_payload["scanner"] == "threat-model-stride"
        assert parsed_payload["authority"] == "routing_context"
        assert parsed_payload["common"]["payload_schema"] == "appsec-review/threat-model-observation/1"


def test_the_published_manifest_leaves_out_the_debug_symbol_shards_it_read(tmp_path: Path) -> None:
    attempt, symbols = SyntheticAttempt(tmp_path), "job_debug_symbol_indexing"
    attempt.accept_catalog()
    syntax = attempt.accept_syntax()
    symbol = _entity(EntityKind.SYMBOL, "s1", {
        "record_kind": "symbol", "artifact_identity": "asr:executable:" + "1" * 64, "artifact_sha256": "a" * 64,
        "debug_sha256": "b" * 64, "compiler_target": "clang", "native_key": "s1", "address_ranges": []})
    shard = attempt.shard(symbols, "debug_symbols", "one", [symbol])
    attempt.accept(symbols, [shard])
    read = attempt.attempt_root / "inputs" / "retrieval-manifest.json"
    read.parent.mkdir(parents=True)
    write_manifest(read, run_id=RUN_ID, target_snapshot=SNAPSHOT, target_root=tmp_path, indexes=[syntax, shard])
    context = replace(attempt.job_context(), input_manifest_path=read, input_manifest_sha256=file_sha256(read))

    published = build_job().handler(context)["outputs"][PUBLISH]["index_manifest"]
    document = json.loads((attempt.run_root / published["path"]).read_bytes())
    assert {item["producer"]["job"] for item in document["indexes"]} == {SYNTAX, JOB_ID}


def test_render_truncation_and_redacted_build_points_report_structured_gaps(tmp_path: Path) -> None:
    attempt = SyntheticAttempt(tmp_path, max_render_nodes=2)
    redacted_points = [
        {**POINTS[0], "name": "<redacted>", "sources": ["server.c", "<redacted>"]},
        {**POINTS[1], "name": "<redacted>"},
    ]
    attempt.accept_catalog(redacted_points)
    attempt.accept_syntax()

    job = build_job()
    outputs = job.handler(attempt.job_context())["outputs"]
    assert outputs[RENDER]["terminal_status"] == "COMPLETED_WITH_GAPS"
    [render_gap] = outputs[RENDER]["gaps"]
    assert (render_gap["code"], render_gap["scope_id"], render_gap["unit_id"]) == (
        GapCode.TRUNCATED.value, "publication.max_render_nodes", RENDER,
    )
    [redacted_gap] = [gap for gap in outputs[STRUCTURE]["gaps"] if gap["scope_id"] == "structure.redacted"]
    assert redacted_gap["code"] == GapCode.PROVENANCE_UNAVAILABLE.value

    out = attempt.attempt_root / "out"
    dfd = json.loads((out / "generated_dfd" / "dfd.json").read_bytes())
    result = json.loads((out / "threat_model_documents" / "result.json").read_bytes())
    md_text = (out / "generated_model_views" / "threat-model.md").read_text(encoding="utf-8")
    assert "<redacted>" not in json.dumps(dfd)
    assert "publication.max_render_nodes" in md_text
    assert render_gap["gap_id"] in {item["gap_id"] for item in result["gaps"]}
    assert len(outputs[RENDER]["views"]) >= 3


def test_load_and_reference_guards_fail_closed(tmp_path: Path) -> None:
    _, handlers = _handlers()

    no_snapshot = SyntheticAttempt(tmp_path / "no_snapshot", snapshot=None)
    with pytest.raises(ThreatModelGenerationFailed, match="no evidence target snapshot"):
        handlers[LOAD](no_snapshot.unit_context(LOAD))

    bad_repo = tmp_path / "bad_repo"
    (bad_repo / "data" / "reference" / "threat-model").mkdir(parents=True)
    invalid_ref = SyntheticAttempt(tmp_path / "invalid_ref", repo_root=bad_repo)
    with pytest.raises(ThreatModelGenerationFailed, match="threat-model reference data is invalid"):
        handlers[LOAD](invalid_ref.unit_context(LOAD))

    mutable_repo = tmp_path / "mutable_repo"
    shutil.copytree(
        ROOT / "data" / "reference" / "threat-model",
        mutable_repo / "data" / "reference" / "threat-model",
    )
    release = Path("data/reference/owasp/crosswalk/asvs-5.0.0-r2")
    shutil.copytree(ROOT / release, mutable_repo / release)
    catalog = Path("data/reference/owasp/catalogs/asvs-5.0.0.json")
    (mutable_repo / catalog).parent.mkdir()
    shutil.copyfile(ROOT / catalog, mutable_repo / catalog)
    changed_ref = SyntheticAttempt(tmp_path / "changed_ref", repo_root=mutable_repo)
    changed_ref.accept_catalog()
    load_out = handlers[LOAD](changed_ref.unit_context(LOAD))
    with (mutable_repo / "data" / "reference" / "threat-model" / "threat-crosswalk.json").open("ab") as fh:
        fh.write(b"\n")
    with pytest.raises(ThreatModelGenerationFailed, match="reference data changed during the attempt"):
        handlers[INTERACTIONS](changed_ref.unit_context(INTERACTIONS, {LOAD: load_out}))


def test_an_attempt_continued_with_an_older_assembly_names_a_gap(tmp_path: Path) -> None:
    _, handlers = _handlers()
    attempt = SyntheticAttempt(tmp_path)
    attempt.accept_catalog()
    attempt.accept_syntax()
    outputs: dict[str, Any] = {LOAD: handlers[LOAD](attempt.unit_context(LOAD))}
    for unit_id in (STRUCTURE, INTERACTIONS, DECLARATIONS, ASSEMBLY, PIECES, THREATS, RESOLVE):
        outputs[unit_id] = handlers[unit_id](attempt.unit_context(unit_id, outputs))

    def older(unit_id: str) -> dict[str, Any]:
        """The unit's output as code before the two fields left it."""
        path = attempt.run_root / outputs[unit_id]["artifact"]["path"]
        value = json.loads(path.read_bytes())
        for record in (value, value.get("assembly", {})):
            for name in ("flow_operations", "unweighted_locations"):
                record.pop(name, None)
        path.write_bytes(json.dumps(value).encode())
        return {**outputs[unit_id], "artifact": {**outputs[unit_id]["artifact"], "sha256": file_sha256(path)}}

    # In this order, because a unit that runs again replaces its own working file.
    for before, unit_id in ((RESOLVE, RENDER), (THREATS, RESOLVE)):
        with pytest.raises(ThreatModelGenerationFailed, match=f"older code.*restart from {JOB_ID} without a step"):
            handlers[unit_id](attempt.unit_context(unit_id, {**outputs, before: older(before)}))
    for before, unit_id in ((PIECES, THREATS), (ASSEMBLY, PIECES)):
        fresh = handlers[unit_id](attempt.unit_context(unit_id, outputs))
        continued = handlers[unit_id](attempt.unit_context(unit_id, {**outputs, before: older(before)}))
        (gap,) = [gap for gap in continued["gaps"] if gap not in fresh["gaps"]]
        assert continued["counts"] == fresh["counts"]
        assert before in gap["reason"] and "flow_operations, unweighted_locations" in gap["reason"]
        assert "priorities may be too low" in gap["reason"]


def test_an_attempt_continued_with_older_control_facts_names_a_gap(tmp_path: Path) -> None:
    _, handlers = _handlers()
    attempt = SyntheticAttempt(tmp_path)
    attempt.accept_catalog()
    attempt.accept_syntax()
    shard = attempt.run_root / "data" / "indexes" / "owasp" / "control-result" / "shard-0000.json"
    atomic_json(shard, {"schema": "appsec-review/owasp-index-shard/1", "family": "control-result",
                        "target_snapshot": SNAPSHOT,
                        "records": [{"id": "cr-1", "control_id": "ASVS-V2.1.1", "outcome": "pass"}]})
    attempt.accept_artifacts("job_owasp_control_assessment", [shard])
    outputs: dict[str, Any] = {LOAD: handlers[LOAD](attempt.unit_context(LOAD))}
    for unit_id in (STRUCTURE, INTERACTIONS, DECLARATIONS):
        outputs[unit_id] = handlers[unit_id](attempt.unit_context(unit_id, outputs))
    lane = outputs[DECLARATIONS]
    older = {**lane, "counts": {key: count for key, count in lane["counts"].items() if key != "judged_functions"}}

    fresh = handlers[ASSEMBLY](attempt.unit_context(ASSEMBLY, outputs))
    continued = handlers[ASSEMBLY](attempt.unit_context(ASSEMBLY, {**outputs, DECLARATIONS: older}))

    (gap,) = [gap for gap in continued["gaps"] if gap not in fresh["gaps"]]
    assert not any(item["scope_id"] == gap["scope_id"] for item in fresh["gaps"])
    assert DECLARATIONS in gap["reason"] and "failed_places" in gap["reason"]
    assert continued["artifact"]["sha256"] == fresh["artifact"]["sha256"]


def test_working_file_custody_digest_json_and_record_guards_fail_closed(tmp_path: Path) -> None:
    _, handlers = _handlers()
    attempt = SyntheticAttempt(tmp_path)
    attempt.accept_catalog()
    attempt.accept_syntax()

    load_out = handlers[LOAD](attempt.unit_context(LOAD))
    structure_out = handlers[STRUCTURE](attempt.unit_context(STRUCTURE, {LOAD: load_out}))
    interactions_out = handlers[INTERACTIONS](attempt.unit_context(INTERACTIONS, {LOAD: load_out}))
    declarations_out = handlers[DECLARATIONS](attempt.unit_context(DECLARATIONS, {LOAD: load_out}))

    outside = attempt.run_root / "outside.json"
    outside.write_bytes(b"{}")
    foreign_out = {
        **structure_out,
        "artifact": {
            "path": outside.relative_to(attempt.run_root).as_posix(),
            "sha256": file_sha256(outside),
            "size_bytes": 2,
        },
    }
    with pytest.raises(ThreatModelGenerationFailed, match="not owned by this attempt"):
        handlers[ASSEMBLY](attempt.unit_context(ASSEMBLY, {
            LOAD: load_out, STRUCTURE: foreign_out, INTERACTIONS: interactions_out, DECLARATIONS: declarations_out,
        }))

    work_path = attempt.run_root / structure_out["artifact"]["path"]
    original_bytes = work_path.read_bytes()
    work_path.write_bytes(original_bytes + b" ")
    with pytest.raises(ThreatModelGenerationFailed, match="changed after it was written"):
        handlers[ASSEMBLY](attempt.unit_context(ASSEMBLY, {
            LOAD: load_out, STRUCTURE: structure_out, INTERACTIONS: interactions_out, DECLARATIONS: declarations_out,
        }))

    bad_json_bytes = b"{not-json"
    work_path.write_bytes(bad_json_bytes)
    bad_json_out = {
        **structure_out,
        "artifact": {
            "path": structure_out["artifact"]["path"],
            "sha256": hashlib.sha256(bad_json_bytes).hexdigest(),
            "size_bytes": len(bad_json_bytes),
        },
    }
    with pytest.raises(ThreatModelGenerationFailed, match="not valid JSON"):
        handlers[ASSEMBLY](attempt.unit_context(ASSEMBLY, {
            LOAD: load_out, STRUCTURE: bad_json_out, INTERACTIONS: interactions_out, DECLARATIONS: declarations_out,
        }))

    bad_schema_bytes = b'{"unexpected": 1}'
    work_path.write_bytes(bad_schema_bytes)
    bad_schema_out = {
        **structure_out,
        "artifact": {
            "path": structure_out["artifact"]["path"],
            "sha256": hashlib.sha256(bad_schema_bytes).hexdigest(),
            "size_bytes": len(bad_schema_bytes),
        },
    }
    with pytest.raises(ThreatModelGenerationFailed, match="working record of facts.structure is invalid"):
        handlers[ASSEMBLY](attempt.unit_context(ASSEMBLY, {
            LOAD: load_out, STRUCTURE: bad_schema_out, INTERACTIONS: interactions_out, DECLARATIONS: declarations_out,
        }))

    work_path.write_bytes(original_bytes)


def test_publish_and_upstream_integrity_guards_fail_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    _, handlers = _handlers()
    attempt = SyntheticAttempt(tmp_path / "publish_guards")
    attempt.accept_catalog()
    shard = attempt.accept_syntax()

    outputs: dict[str, Mapping[str, Any]] = {}
    for unit_id in (LOAD, STRUCTURE, INTERACTIONS, DECLARATIONS, ASSEMBLY, PIECES, THREATS, RESOLVE, RENDER):
        outputs[unit_id] = handlers[unit_id](attempt.unit_context(unit_id, outputs))

    mmd_identity = dict(outputs[RENDER]["views"]["dfd.mmd"])
    mmd_path = attempt.run_root / mmd_identity["path"]
    original_mmd = mmd_path.read_bytes()
    tampered_mmd = original_mmd + b"\n%% drift\n"
    mmd_path.write_bytes(tampered_mmd)
    drifted_render = {
        **outputs[RENDER],
        "views": {
            **outputs[RENDER]["views"],
            "dfd.mmd": {
                "path": mmd_identity["path"],
                "sha256": hashlib.sha256(tampered_mmd).hexdigest(),
                "size_bytes": len(tampered_mmd),
            },
        },
    }
    with pytest.raises(ThreatModelGenerationFailed, match="generated views differ from a fresh render"):
        handlers[PUBLISH](attempt.unit_context(PUBLISH, {**outputs, RENDER: drifted_render}))
    mmd_path.write_bytes(original_mmd)

    tm7_identity = dict(outputs[RENDER]["exports"]["threat-model.tm7"])
    tm7_path = attempt.run_root / tm7_identity["path"]
    original_tm7 = tm7_path.read_bytes()
    tampered_tm7 = original_tm7 + b"<!-- drift -->\n"
    tm7_path.write_bytes(tampered_tm7)
    drifted_exports = {
        **outputs[RENDER],
        "exports": {
            **outputs[RENDER]["exports"],
            "threat-model.tm7": {
                "path": tm7_identity["path"],
                "sha256": hashlib.sha256(tampered_tm7).hexdigest(),
                "size_bytes": len(tampered_tm7),
            },
        },
    }
    with pytest.raises(ThreatModelGenerationFailed, match="generated exports differ from a fresh render"):
        handlers[PUBLISH](attempt.unit_context(PUBLISH, {**outputs, RENDER: drifted_exports}))
    tm7_path.write_bytes(original_tm7)

    real_documents = tm_job._documents
    calls = 0

    def impure_documents(
        unit: UnitContext,
        gaps: Sequence[Mapping[str, Any]],
        artifacts: Mapping[str, Mapping[str, Any]] | None = None,
    ) -> Documents:
        nonlocal calls
        calls += 1
        built = real_documents(unit, gaps, artifacts)
        if calls == 2:
            return replace(built, dfd={**built.dfd, "elements": []})
        return built

    with monkeypatch.context() as mp:
        mp.setattr(tm_job, "_documents", impure_documents)
        mp.setattr(tm_job, "validate_documents", lambda *_args: None)
        with pytest.raises(ThreatModelGenerationFailed, match="not a pure function of the working records"):
            handlers[PUBLISH](attempt.unit_context(PUBLISH, outputs))

    with monkeypatch.context() as mp:
        mp.setattr(tm_job, "validate_documents", lambda *_args: (_ for _ in ()).throw(ValueError("broken doc")))
        with pytest.raises(ThreatModelGenerationFailed, match="broken doc"):
            handlers[PUBLISH](attempt.unit_context(PUBLISH, outputs))

    mismatched_pin = SyntheticAttempt(tmp_path / "mismatched_pin")
    mismatched_pin.accept_catalog()
    mismatched_pin.accept_syntax()
    mismatched_view = IndexEvidenceView(mismatched_pin.run_root, {SYNTAX: "0" * 64})
    with pytest.raises(UpstreamIntegrityError, match="not the one this attempt admitted"):
        mismatched_view.entities(SYNTAX, "tree_sitter_ast", EntityKind.AST_NODE.value, limit=1)

    pinned_view = IndexEvidenceView(attempt.run_root, dict(attempt.pins))
    assert pinned_view.entities(SYNTAX, "tree_sitter_ast", EntityKind.AST_NODE.value, limit=1)
    for sqlite_file in [
        attempt.run_root / shard.relative_path,
        *sorted((attempt.run_root / "jobs" / SYNTAX).rglob("*.sqlite")),
    ]:
        if sqlite_file.is_file():
            sqlite_file.parent.chmod(0o755)
            sqlite_file.chmod(0o644)
            sqlite_file.write_bytes(sqlite_file.read_bytes() + b"\0")
    with pytest.raises(UpstreamIntegrityError, match="changed after acceptance|not the one this attempt admitted"):
        pinned_view.entities(SYNTAX, "tree_sitter_ast", EntityKind.AST_NODE.value, limit=1)


def test_tunable_switches_deployment_requirement_and_declarations_end_to_end(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    req_attempt = SyntheticAttempt(
        tmp_path / "req_deploy",
        overrides={
            "require_deployment_inventory": True,
            "emit_tm7": False,
            "emit_otm": False,
            "emit_sarif": False,
            "emit_svg": False,
            "emit_piece_models": False,
            "emit_element_stride_threats": False,
        },
    )
    digest = hashlib.sha256(SERVER_C).hexdigest()
    loc = SourceLocation(SNAPSHOT, "server.c", digest, 0, 10, 1, 1, 1, 11, {}, "unit", 1.0)
    secret_entity = _entity(
        EntityKind.SYMBOL,
        "sym:admin_token",
        {"symbol": "verify_admin_session_token"},
        name="verify_admin_session_token",
        location=loc,
    )
    req_attempt.accept(CATALOG, [
        req_attempt.shard(CATALOG, "analysis", "default", [secret_entity]),
        req_attempt.shard(CATALOG, "build", "default", [_build_unit()]),
        req_attempt.shard(CATALOG, "components", "default", ()),
        req_attempt.shard(CATALOG, "documents", "default", ()),
        req_attempt.shard(CATALOG, "source", "default", ()),
    ])
    req_attempt.accept_syntax()
    owasp_shard_path = req_attempt.run_root / "data" / "indexes" / "owasp" / "control-result" / "shard-0000.json"
    atomic_json(owasp_shard_path, {
        "schema": "appsec-review/owasp-index-shard/1",
        "family": "control-result",
        "target_snapshot": SNAPSHOT,
        "records": [{
            "id": "cr-v2",
            "control_id": "ASVS-V2.1.1",
            "outcome": "pass",
            "summary": "Authentication enforced on network ingress",
        }],
    })
    req_attempt.accept_artifacts("job_owasp_control_assessment", [owasp_shard_path])

    job = build_job()
    outputs = job.handler(req_attempt.job_context())["outputs"]
    assert outputs[LOAD]["terminal_status"] == "COMPLETED_WITH_GAPS"
    assert [gap["reason"] for gap in outputs[LOAD]["gaps"] if gap["scope_id"] == "job_deployment_inventory"] == [
        DEPLOYMENT_GAP,
    ]
    out = req_attempt.attempt_root / "out"
    model = json.loads((out / "generated_threat_model" / "threat-model.json").read_bytes())
    result = json.loads((out / "threat_model_documents" / "result.json").read_bytes())
    assert model["pieces"] == [] and result["counts"]["pieces"] == 0
    assert not any(key.startswith(f"{EXPORT_DIRECTORY}/") for key in result["artifacts"])
    assert "views/dfd.svg" not in result["artifacts"]
    assert all(t["flow_ids"] for t in model["threats"])
    assert any(a["asset_kind"] == "session_token" for a in model["assets"])
    assert any(r["kind"] == "privileged_administrator" for r in model["roles"])
    assert model["threats"] and all(not t["mitigation"]["evidence"] for t in model["threats"])
    assert all(a["state"] == "cannot_verify" for t in model["threats"] for a in t["control_assessments"])

    handlers = {u.unit_id: u.handler for u in job.units}
    tiny_unit_ctx = req_attempt.unit_context(PUBLISH, outputs)
    tiny_limits = replace(tiny_unit_ctx.job.config.typed_settings.limits, max_core_bundle_kb=64)
    object.__setattr__(tiny_limits, "max_core_bundle_kb", 1)
    with monkeypatch.context() as mp:
        mp.setattr(type(tiny_unit_ctx.job.config.typed_settings), "limits", property(lambda _self: tiny_limits))
        with pytest.raises(ThreatModelGenerationFailed, match="exceeds max_core_bundle_kb"):
            handlers[PUBLISH](tiny_unit_ctx)
