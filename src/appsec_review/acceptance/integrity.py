"""Check that one attempt's identifiers, hashes and paths are populated and consistent in its own run.

Two drivers of a job (docs/processes/local-dagster-parity.md) may record different run ids, attempt
ids, Dagster ids, hashes and paths; those differences do not fail parity. What must hold on each
side is that every such value is present and correct where it is used:

- the claim, status and handoff name this run, job and attempt, and agree with each other;
- the job's latest pointer names this handoff and its actual hash;
- every artifact the handoff lists, and every path-and-hash reference in the result (including the
  rows an internal unit keeps in its own result file), resolves to bytes with the recorded hash (and
  size, where recorded): run-owned references inside the run, target-relative ones inside the target
  checkout;
- every upstream handoff hash the attempt bound is the one that job accepted in this run, so the
  chain of hashes is consistent from job to job.
"""

from __future__ import annotations

from collections.abc import Iterator, Mapping
import hashlib
import json
from pathlib import Path
from typing import Any

from appsec_review.runtime.artifacts import (
    INSTANCE_STATUS_SCHEMA,
    iter_instance_gaps,
    resolve_current_attempt,
)
from appsec_review.runtime.unit_results import unit_output

from .diff import Difference

_ACCEPTED_TERMINAL = {"SUCCEEDED", "COMPLETED_WITH_GAPS"}
_RUN_PREFIXES = {"data", "jobs"}


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _read(path: Path) -> dict[str, Any] | None:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return value if isinstance(value, dict) else None


def _references(value: Any, where: str) -> Iterator[tuple[str, Mapping[str, Any]]]:
    if isinstance(value, Mapping):
        if isinstance(value.get("path"), str) and isinstance(value.get("sha256"), str):
            yield where, value
        for key, child in value.items():
            yield from _references(child, f"{where}.{key}")
    elif isinstance(value, list):
        for index, child in enumerate(value):
            yield from _references(child, f"{where}[{index}]")


def _is_immutable_attempt(run_root: Path, attempt: Path, status: Mapping[str, Any]) -> bool:
    if (attempt / "handoff.json").is_file():
        return False
    if status.get("schema") == INSTANCE_STATUS_SCHEMA:
        return True
    try:
        rel = attempt.resolve().relative_to(run_root.resolve())
    except ValueError:
        return False
    return len(rel.parts) == 4 and rel.parts[0] == "jobs"


def _immutable_integrity(
    job_id: str,
    run_root: Path,
    run_id: str,
    attempt: Path,
    claim: Mapping[str, Any],
    status: Mapping[str, Any],
    problem,
) -> None:
    instance = attempt.parent.name
    if status.get("instance") != instance:
        problem("status.instance", instance, status.get("instance"))
    terminal = status.get("terminal_status")
    if terminal not in _ACCEPTED_TERMINAL:
        problem("status.terminal_status", "SUCCEEDED or COMPLETED_WITH_GAPS", terminal)
    for key in ("source_fingerprint", "resolved_config_sha256"):
        if claim and key in claim and claim.get(key) != status.get(key):
            problem(f"status.{key}", claim.get(key), status.get(key))
    if claim and claim.get("job_config_sha256") and status.get("job_config_sha256"):
        if claim.get("job_config_sha256") != status.get("job_config_sha256"):
            problem("status.job_config_sha256", claim.get("job_config_sha256"), status.get("job_config_sha256"))
    if not status.get("resolved_config_sha256"):
        problem("status.resolved_config_sha256", "a populated identity", status.get("resolved_config_sha256"))
    current_target = resolve_current_attempt(run_root, job_id, instance)
    if current_target is None:
        problem("current", attempt.name, "<absent>")
    elif current_target.resolve() != attempt.resolve():
        problem("current", attempt.name, current_target.name)
    upstream_attempts = claim.get("upstream_attempts")
    if isinstance(upstream_attempts, Mapping):
        for upstream_job, inst_map in sorted(upstream_attempts.items()):
            if not isinstance(inst_map, Mapping):
                continue
            for up_inst, expected_attempt in sorted(inst_map.items()):
                actual_dir = resolve_current_attempt(run_root, str(upstream_job), str(up_inst))
                actual_name = actual_dir.name if actual_dir is not None else "<absent>"
                if actual_name != expected_attempt:
                    problem(f"upstream.{upstream_job}.{up_inst}", expected_attempt, actual_name)
    for artifact_name in status.get("published_artifacts") or ():
        out_dir = (attempt / "out" / str(artifact_name)).resolve()
        if attempt.resolve() not in out_dir.parents or not out_dir.exists():
            problem(f"out.{artifact_name}", "a published artifact directory", "<absent>")
    gap_count = status.get("gap_count")
    if isinstance(gap_count, int) and gap_count > 0:
        recorded_gaps = len(list(iter_instance_gaps(attempt)))
        if recorded_gaps != gap_count:
            problem("gaps.jsonl", gap_count, recorded_gaps)


def attempt_integrity(job_id: str, run_root: Path, run_id: str, attempt: Path | None,
                      side: str, target_root: Path | None = None) -> list[Difference]:
    """Integrity problems of ``attempt`` within ``run_root``, labelled with the driver ``side``.

    A path-and-hash reference under ``jobs/`` or ``data/`` names a run-owned artifact. Any other
    relative one is checked against ``target_root`` when it is given and the file exists there; one
    that does not is relative to a build workspace and is skipped.
    """

    problems: list[Difference] = []

    def problem(path: str, expected: Any, actual: Any) -> None:
        problems.append(Difference(job_id, "integrity", f"{side}:{path}", str(expected), str(actual)))

    run_root = Path(run_root).resolve()
    if attempt is None:
        problem("attempt", "an attempt", "<absent>")
        return problems
    claim_doc = _read(attempt / "claim.json")
    status_doc = _read(attempt / "status.json")
    immutable = _is_immutable_attempt(run_root, attempt, status_doc or {})
    handoff_doc = None if immutable else _read(attempt / "handoff.json")
    required_docs: list[tuple[str, dict[str, Any] | None]] = [("status", status_doc)]
    if not immutable:
        required_docs.extend([("claim", claim_doc), ("handoff", handoff_doc)])
    for name, document in required_docs:
        if document is None:
            problem(f"{name}.json", "a readable document", "<absent>")
    present_docs: list[tuple[str, dict[str, Any]]] = [
        (name, document)
        for name, document in (("claim", claim_doc), ("status", status_doc), ("handoff", handoff_doc))
        if document is not None
    ]
    claim, status, handoff = claim_doc or {}, status_doc or {}, handoff_doc or {}
    for name, document in present_docs:
        for key, expected in (("job_id", job_id), ("attempt_id", attempt.name)) + (
                (("run_id", run_id),) if name != "handoff" else ()):
            if document.get(key) != expected:
                problem(f"{name}.{key}", expected, document.get(key))
    if immutable:
        if status_doc is not None:
            _immutable_integrity(job_id, run_root, run_id, attempt, claim, status, problem)
    elif handoff:
        if handoff.get("status") != "ACCEPTED":
            problem("handoff.status", "ACCEPTED", handoff.get("status"))
        if status and status.get("status") != handoff.get("completion_status"):
            problem("status.status", handoff.get("completion_status"), status.get("status"))
        for key in ("source_fingerprint", "input_identity"):
            if claim and claim.get(key) != handoff.get(key):
                problem(f"handoff.{key}", claim.get(key), handoff.get(key))
        if claim and dict(claim.get("upstream_handoffs") or {}) != dict(handoff.get("upstream_handoff_sha256") or {}):
            problem("handoff.upstream_handoff_sha256", claim.get("upstream_handoffs"),
                    handoff.get("upstream_handoff_sha256"))
        if handoff.get("source_fingerprint") not in {None, "none"} and not claim.get("target_root"):
            problem("claim.target_root", "the target the attempt read", claim.get("target_root"))
        for key in ("implementation_identity", "schema_identity", "validation_identity", "resolved_config_sha256",
                    "job_config_sha256"):
            if not handoff.get(key):
                problem(f"handoff.{key}", "a populated identity", handoff.get(key))
        latest = _read(run_root / "data" / "jobs" / job_id / "latest.json")
        handoff_path = attempt / "handoff.json"
        if latest is None:
            problem("latest.json", "a pointer to the accepted handoff", "<absent>")
        else:
            if (run_root / str(latest.get("handoff_path", ""))).resolve() != handoff_path.resolve():
                problem("latest.json.handoff_path", handoff_path.relative_to(run_root).as_posix(),
                        latest.get("handoff_path"))
            if latest.get("handoff_sha256") != _sha256(handoff_path):
                problem("latest.json.handoff_sha256", _sha256(handoff_path), latest.get("handoff_sha256"))
        for upstream, digest in sorted(dict(handoff.get("upstream_handoff_sha256") or {}).items()):
            pointer = _read(run_root / "data" / "jobs" / upstream / "latest.json")
            if pointer is None or pointer.get("handoff_sha256") != digest:
                problem(f"upstream.{upstream}", digest, (pointer or {}).get("handoff_sha256", "<absent>"))
    target_base = Path(target_root).resolve() if target_root is not None else None
    digests: dict[Path, str] = {}

    def check(where: str, reference: Mapping[str, Any]) -> None:
        relative = str(reference["path"])
        if relative.startswith("/") or relative.startswith("<"):
            return
        base, label = (
            (run_root, "the run")
            if relative.split("/", 1)[0] in _RUN_PREFIXES
            else (target_base, "the target")
        )
        if base is None:
            return
        target = (base / relative).resolve()
        if label == "the target" and not target.is_file():
            # Not a target file: a path relative to the build workspace (build/..., out/...), which
            # the catalog hashes where the build ran and not in the checkout.
            return
        if base not in target.parents or not target.is_file():
            problem(f"{where}.path", f"a file inside {label}", relative)
            return
        if target not in digests:
            digests[target] = _sha256(target)
        if digests[target] != reference["sha256"]:
            problem(f"{where}.sha256", reference["sha256"], digests[target])
        size = reference.get("size_bytes")
        if isinstance(size, int) and size != target.stat().st_size:
            problem(f"{where}.size_bytes", size, target.stat().st_size)

    def check_unit_rows(unit_id: str, output: Mapping[str, Any]) -> None:
        """Check the rows an internal unit left in its own file; they are released on return."""
        try:
            rows = unit_output(run_root, output)
        except (OSError, ValueError) as exc:
            problem(f"result.outputs.{unit_id}.unit_result", "the unit's recorded rows", exc)
            return
        if rows is not output:
            for where, reference in _references(rows, f"result.outputs.{unit_id}"):
                check(where, reference)

    for where, reference in _references(handoff.get("artifacts", []), "handoff.artifacts"):
        check(where, reference)
    result = _read(attempt / "result.json") or {}
    for where, reference in _references(result, "result"):
        check(where, reference)
    outputs = result.get("outputs")
    if isinstance(outputs, Mapping):
        for unit_id, output in outputs.items():
            check_unit_rows(unit_id, output)
    return problems
