"""Runs of the index job over a made-up target, its Lean records and its built files."""
from __future__ import annotations

from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
import json
from pathlib import Path
from typing import Any

from appsec_review.config import load_config
from appsec_review.jobs import artifacts as A
from appsec_review.jobs.job_lean_coverage_indexing import JOB_ID, build_job
from appsec_review.lean.coverage.query import LeanCoverage
from appsec_review.lean.determination.claims import Claim
from appsec_review.lean.determination.proposition import FrozenProposition
from appsec_review.lean.determination.result import DeterminationResult
from appsec_review.lean.determination.statement_check import StatementCheck
from appsec_review.retrieval.index import IndexBuilder
from appsec_review.retrieval.model import EntityKind, EntityRecord, LogicalIdentity, RelationKind, RelationRecord
from appsec_review.runtime import Artifact, Job, JobContext, JobRunner, TargetAccess
from appsec_review.runtime.artifacts import current_link_path
from tests.capture_fakes import build_capture_toml
from tests.unit.lean_determination.examples import PATH, Target, claim_set, sha

File = tuple[Artifact, str, bytes]
SERVER, OBJECT = sha("server"), sha("packet.o")
FLAGS = ("/usr/bin/clang++", "-O2", "-g", "-DNDEBUG", "-c", PATH)
#: What a job's section needs besides being there.
SETTINGS = {
    "job_cpp_compiled_analysis": 'lane = "cpp"',
    "job_lean_claim_intake": "enabled = true\nrun_findings = true\nrun_states = []\nlists = []\nsarif = []",
    "job_lean_history": "enabled = false\nassumptions = []\ndeclarations = []",
    "job_target_catalog": "max_document_files = 1\nmax_document_file_bytes = 1024\nmax_document_records = 1",
}
TOML = """[runtime]
runs_dir = "runs"
data_dir = "data"
"""


def document(artifact: Artifact, name: str, value: Any) -> File:
    return artifact, name, json.dumps(value.to_dict() if hasattr(value, "to_dict") else value).encode()


def lean(target: Target, *, compared: bool = True, summary: Sequence[dict[str, Any]] = ()) -> list[File]:
    """What the model generation and comparison jobs publish for the target."""
    folder = "release--packet"
    done = {"contract_id": "packet", "build_profile": "release", "status": "generated", "functions": 2}
    files = [document(A.LEAN_COMPONENT_CONTRACT, f"{folder}/component-contract.json", target.contract),
             document(A.LEAN_MODEL_MANIFEST, f"{folder}/model-manifest.json", target.manifest),
             document(A.LEAN_SNAPSHOT_INVENTORY, f"{folder}/snapshot-inventory.json", target.graph.inventory),
             document(A.LEAN_MODEL_GENERATION_TOOL_IO, "summary.json", {"components": list(summary) or [done]})]
    if compared:
        files += [document(A.LEAN_FUNCTION_CORRESPONDENCE, f"{folder}/{name}.json", row)
                  for name, row in target.state.correspondences.items()]
    return files


def findings(target: Target, claims: Sequence[Claim], frozen: Iterable[FrozenProposition] = (),
             results: Iterable[DeterminationResult] = (), checks: Iterable[StatementCheck] = ()) -> list[File]:
    traced = [{"claim_id": row.claim_id, "origin": "new", "note": "It was traced."} for row in claims]
    return [document(A.LEAN_CLAIM_SET, "lean-claim-set.json", claim_set(target, *claims)),
            document(A.LEAN_CLAIM_INTAKE, "lean-claim-intake.json", {"claims": traced}),
            *(document(A.LEAN_FROZEN_PROPOSITION, f"statement-{number}.json", row) for number, row in enumerate(frozen)),
            *(document(A.LEAN_UNFROZEN_RESULT, f"result-{number}.json", row) for number, row in enumerate(results)),
            *(document(A.LEAN_STATEMENT_CHECK, f"check-{number}.json", row) for number, row in enumerate(checks))]


def _identity(kind: EntityKind, name: str) -> LogicalIdentity:
    return LogicalIdentity.derive(kind, "snapshot", {"name": name})


def _entity(kind: EntityKind, name: str, payload: dict[str, Any], text: str = "") -> EntityRecord:
    return EntityRecord(_identity(kind, name), name, name.rsplit("#", 1)[-1], text, payload)


def _index(folder: Path, artifact: Artifact, name: str, rows: Iterable[EntityRecord],
           relations: Iterable[RelationRecord] = ()) -> File:
    folder.mkdir(parents=True, exist_ok=True)
    builder = IndexBuilder(folder / f"{name}.sqlite", name=name, fingerprint=sha(name), target_snapshot="snapshot")
    for row in rows:
        builder.add_entity(row)
    for relation in relations:
        builder.add_relation(relation)
    builder.add_coverage(name, "complete")
    builder.build()
    return artifact, f"{name}.sqlite", (folder / f"{name}.sqlite").read_bytes()


def built(folder: Path, *, debug: bool = True) -> list[File]:
    """A server with the code of ``parse``, a copy of ``read_u16`` inside it, and one more function of the target."""
    program = _entity(EntityKind.EXECUTABLE, "server", {
        "artifact_id": "server", "path": "/work/build/server", "sha256": SERVER, "kind": "pie_executable", "build_id": "ab12"})
    compiled = _entity(EntityKind.OBJECT_FILE, "packet.o", {
        "artifact_id": "packet.o", "path": "/work/build/packet.o", "sha256": OBJECT, "kind": "object", "build_id": None})
    action = _entity(EntityKind.BUILD_ACTION, "compile", {
        "classification": "compiler", "argv": list(FLAGS), "discovered_inputs": [{"path": f"source/{PATH}"}],
        "linked_artifact_ids": ["packet.o"]})
    files = [_index(folder, A.BUILD_SECURITY, "build_security", (program, compiled, action), (RelationRecord(
        RelationKind.LINKS_INTO, compiled.identity.value, program.identity.value, True, 1.0),))]
    tables = []
    for owner, names in ((program, {"parse": "1000", "main": "1100", "extra": "1200"}), (compiled, {"parse": "0"})):
        tables.append(_entity(owner.identity.kind, owner.native_id + "-table", {
            "artifact_id": owner.native_id, "path": owner.payload["path"], "sha256": owner.payload["sha256"],
            "symbols": len(names), "tools": {"nm": {"exit_code": 0, "output_truncated": False}}}))
        tables += [_entity(EntityKind.SYMBOL, f"{owner.native_id}#{name}", {"artifact_id": owner.native_id},
                           f"{name} T {int(address, 16):016x} 40") for name, address in names.items()]
    files.append(_index(folder, A.CPP_BINARY_SYMBOLS, "compiled", tables))
    if not debug:
        return files

    def record(kind: str, key: str, name: str, parent: str | None = None, start: int | None = None, **values: Any) -> EntityRecord:
        return _entity(EntityKind.SYMBOL, f"debug-{key}#{name}", {
            "record_kind": kind, "artifact_identity": program.identity.value, "artifact_sha256": SERVER,
            "debug_sha256": SERVER, "compiler_target": "clang", "native_key": key, "parent_key": parent,
            "address_ranges": [] if start is None else [{"start": start, "end": start + 0x40}],
            "debug_evidence": {"path": "build/server", "kind": "executable", "delivery_status": "unknown"},
            "source_mapping": "exact", "native_offset": key, **values})

    rows = [record("compilation_unit", "cu", "packet", source_path=PATH)]
    for number, (name, line, start) in enumerate((
            ("parse", 11, 0x1000), ("read_u16", 1, None), ("extra", 90, 0x1200), ("main", 201, 0x1100))):
        rows.append(record("symbol", f"f{number}", name, "cu", start, qualified_name=name, source_path=PATH, line=line))
    rows.append(record("inline_frame", "i0", "read_u16", "f0", 0x1010, abstract_origin="f1"))
    return [*files, _index(folder, A.NORMALIZED_SYMBOLS, "debug_symbols", rows)]


@dataclass(frozen=True)
class Outcome:
    status: dict[str, Any]
    run_root: Path
    gaps: tuple[str, ...]
    index: LeanCoverage | None
    another: Callable[..., dict[str, Any]]
    """Runs one more job in the same run."""

    def rows(self, mode: str, **filters: Any) -> list[dict[str, Any]]:
        assert self.index is not None
        rows, more = self.index.query(mode, limit=500, **filters)
        assert not more
        return rows

    def one(self, mode: str, **filters: Any) -> dict[str, Any]:
        [row] = self.rows(mode, **filters)
        return row

    @property
    def codes(self) -> set[str]:
        return {row["code"] for row in self.rows("gaps")}


def run(root: Path, files: Sequence[File], *, source: str = "one", crashed: Iterable[str] = ()) -> Outcome:
    """Publish the files as their own jobs would, then run the index job in the same run.

    ``source`` names the state of the target the run reviews. It is the one of ``Target()`` unless given.
    ``crashed`` jobs fail twice under the runtime's guard instead, which then publishes placeholders for them.
    """
    crashed = frozenset(crashed)
    by_job: dict[str, list[File]] = {"job_review_intake": [], **{job_id: [] for job_id in sorted(crashed)}}
    for row in files:
        if row[0].job not in crashed:
            by_job.setdefault(row[0].job, []).append(row)
    lines = [TOML]
    for job_id in sorted({*by_job, JOB_ID}):
        lines += [f"[jobs.{job_id}]", f'name = "{job_id.removeprefix("job_")}"', f"[jobs.{job_id}.settings]",
                  SETTINGS.get(job_id, "enabled = true")]
    lines += [f"[jobs.{JOB_ID}.steps.index]", "workers = 1", f"[jobs.{JOB_ID}.steps.index.tasks.lean_coverage]", ""]
    config, checkout = root / "appsec-review.toml", root / "target"
    checkout.mkdir(parents=True)
    config.write_text("\n".join(lines) + build_capture_toml(), encoding="utf-8")
    loaded = load_config(config)
    runner, run_id = JobRunner(loaded), None
    for job_id, rows in by_job.items():
        def publish(context: JobContext, job_id: str = job_id, rows: list[File] = rows) -> dict[str, Any]:
            if job_id in crashed:
                raise RuntimeError("made-up crash")
            for artifact, name, content in rows:
                context.write_bytes(artifact, name, content)
            return {"terminal_status": "SUCCEEDED"}

        produces = A.ARTIFACTS_BY_JOB[job_id] if job_id in crashed else tuple(dict.fromkeys(row[0] for row in rows))
        run_id = JobRunner(loaded, oom_guard=job_id in crashed).run(
            Job(job_id, job_id.removeprefix("job_"), publish, target_access=TargetAccess.CHECKOUT, produces=produces),
            run_id=run_id, target_root=checkout, source_fingerprint=sha(source))["run_id"]

    def another(job_id: str, handler: Callable[[JobContext], dict[str, Any]]) -> dict[str, Any]:
        return runner.run(Job(job_id, job_id.removeprefix("job_"), handler, produces=()), run_id=run_id)

    outcome = runner.run(build_job(), run_id=run_id, target_root=checkout, source_fingerprint=sha(source))
    run_root = loaded.runtime.runs_dir / outcome["run_id"]
    gaps = current_link_path(run_root, JOB_ID) / "gaps.jsonl"
    return Outcome(outcome["status"], run_root, tuple(
        json.loads(row)["reason"] for row in gaps.read_text("utf-8").splitlines()) if gaps.exists() else (),
        LeanCoverage.of_run(run_root, reader="operator"), another)
