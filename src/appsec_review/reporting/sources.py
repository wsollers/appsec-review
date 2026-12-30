"""Read-only access to the run artifacts the report is built from.

Offline reading never writes; job execution records immutable cell consumption receipts.
A missing, unreadable or malformed artifact becomes a *named gap* on the reader
(``reader.gaps``); the report then says so instead of failing or implying that the artifact was clean.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import json
from pathlib import Path
import re
from typing import Any, Iterator, Mapping

from appsec_review.storage.whole_file import read_file_text, read_pieces

MAX_JSON_BYTES = 64 * 1024 * 1024
JOB = "job_inference_security_review"
PACKAGE_ASSEMBLY_JOB = "job_review_package_assembly"
_CELL_ID = re.compile(rb'"cell_id"\s*:\s*"(cell-[0-9a-f]{16,128})"')
_SAFE_SEGMENT = re.compile(r"^[A-Za-z0-9._-]{1,200}$")


def file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in read_pieces(stream):
            digest.update(chunk)
    return digest.hexdigest()


@dataclass(slots=True)
class Ledger:
    """Everything the review ledger shards say, indexed for the report."""

    events: list[dict[str, Any]] = field(default_factory=list)
    claims: dict[str, dict[str, Any]] = field(default_factory=dict)
    claim_order: list[str] = field(default_factory=list)
    relations: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    transitions: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    duplicates: dict[str, dict[str, Any]] = field(default_factory=dict)
    requests: dict[str, dict[str, Any]] = field(default_factory=dict)
    gaps: list[dict[str, Any]] = field(default_factory=list)
    cells: dict[str, dict[str, Any]] = field(default_factory=dict)
    shards: int = 0

    def claim_state(self, claim_id: str) -> str:
        if claim_id in self.duplicates:
            return "duplicate"
        steps = self.transitions.get(claim_id)
        if steps:
            return str(steps[-1].get("to_state", "unknown"))
        return str(self.claims.get(claim_id, {}).get("state", "proposed"))


def ledger_lines(path: Path) -> list[str]:
    """One event per line. A model's text may hold U+2028, which ``str.splitlines`` would cut at."""
    return read_file_text(path).split("\n")


class RunReader:
    def __init__(self, run_dir: Path) -> None:
        self.run_dir = Path(run_dir)
        self.data = self.run_dir / "data"
        self.gaps: list[str] = []
        self._named: set[str] = set()

    def gap(self, message: str) -> None:
        if message not in self._named:
            self._named.add(message)
            self.gaps.append(message)

    def rel(self, path: Path) -> str:
        try:
            return path.relative_to(self.run_dir).as_posix()
        except ValueError:
            return path.name

    def read_json(self, path: Path, name: str) -> Any | None:
        try:
            if path.stat().st_size > MAX_JSON_BYTES:
                self.gap(f"{name}: {self.rel(path)} exceeds the {MAX_JSON_BYTES} byte read bound")
                return None
            return json.loads(read_file_text(path))
        except FileNotFoundError:
            self.gap(f"{name}: {self.rel(path)} is missing")
        except (OSError, ValueError) as exc:
            self.gap(f"{name}: {self.rel(path)} is unreadable ({type(exc).__name__})")
        return None

    def _job_attempt_dirs(self, job_id: str) -> list[Path]:
        from appsec_review.runtime.artifacts import completed_instances

        completed = [attempt_dir for _, attempt_dir, _ in completed_instances(self.run_dir, job_id)]
        if completed:
            return completed
        job_root = self.run_dir / "jobs" / job_id
        if not job_root.is_dir():
            return []
        latest_per_instance: list[Path] = []
        for inst_dir in sorted(p for p in job_root.iterdir() if p.is_dir() and not p.is_symlink()):
            attempts = sorted(p for p in inst_dir.glob("attempt_*") if p.is_dir() and not p.is_symlink())
            if attempts:
                latest_per_instance.append(attempts[-1])
        return latest_per_instance

    def first_json(self, patterns: tuple[str, ...], name: str) -> tuple[Path, Any] | None:
        for pattern in patterns:
            found = sorted(self.run_dir.glob(pattern))
            if found:
                path = found[-1]
                value = self.read_json(path, name)
                return (path, value) if value is not None else None
        self.gap(f"{name}: no artifact matches {patterns[0]}")
        return None

    # -- final report and publication handoffs -------------------------------------------------

    def final_report(self) -> tuple[Path, dict[str, Any]] | None:
        for attempt_dir in reversed(self._job_attempt_dirs("job_final_report_publication")):
            direct = attempt_dir / "out" / "final_report" / "final-report.json"
            candidates = [direct] if direct.is_file() else sorted(attempt_dir.glob("**/final-report.json"))
            if candidates:
                path = candidates[-1]
                value = self.read_json(path, "final report")
                return (path, value) if isinstance(value, dict) else None
        found = self.first_json(("data/jobs/job_final_report_publication/attempts/*/steps/report/tasks/assemble/final-report.json",
                                 "data/jobs/job_final_report_publication/**/final-report.json"), "final report")
        if found is None or not isinstance(found[1], dict):
            return None
        return found[0], found[1]

    def handoff(self, job_id: str) -> dict[str, Any] | None:
        from appsec_review.indexing.store import accepted_handoff

        try:
            accepted = accepted_handoff(self.run_dir, job_id)
        except ValueError:
            accepted = None
        if accepted is not None:
            return dict(accepted.handoff)
        found = sorted(self.run_dir.glob(f"data/jobs/{job_id}/attempts/*/handoff.json"))
        if not found:
            self.gap(f"{job_id} handoff: not found")
            return None
        value = self.read_json(found[-1], f"{job_id} handoff")
        return value if isinstance(value, dict) else None

    # -- ledger ---------------------------------------------------------------------------------

    def ledger(self) -> Ledger:
        ledger = Ledger()
        shards: list[Path] = []
        seen_shards: set[Path] = set()
        for attempt_dir in self._job_attempt_dirs(JOB):
            found_ledgers = sorted(attempt_dir.glob("**/ledger.jsonl"))
            if not found_ledgers:
                found_ledgers = sorted(attempt_dir.glob("**/claim-ledger.jsonl"))
            for shard in found_ledgers:
                resolved = shard.resolve()
                if resolved not in seen_shards:
                    seen_shards.add(resolved)
                    shards.append(shard)
        if not shards:
            shards = sorted(self.run_dir.glob(f"data/jobs/{JOB}/attempts/*/steps/*/tasks/*/ledger.jsonl"))
        if not shards:
            self.gap("review ledger: no ledger shard found")
            return ledger
        for shard in shards:
            ledger.shards += 1
            try:
                lines = ledger_lines(shard)
            except (OSError, ValueError) as exc:
                self.gap(f"review ledger: {self.rel(shard)} is unreadable ({type(exc).__name__})")
                continue
            for number, line in enumerate(lines, 1):
                if not line.strip():
                    continue
                try:
                    event = json.loads(line)
                    kind, body = event["kind"], event["body"]
                    subject = event["subject_id"]
                except (ValueError, KeyError, TypeError):
                    self.gap(f"review ledger: {self.rel(shard)} line {number} is not a ledger event")
                    continue
                if not isinstance(body, dict):
                    self.gap(f"review ledger: {self.rel(shard)} line {number} has no body")
                    continue
                ledger.events.append(event)
                _index_event(ledger, str(kind), str(subject), body)
        return ledger

    # -- cell receipts -------------------------------------------------------------------------

    def read_cell_receipt(self, path: Path) -> Any | None:
        from appsec_review.storage.shared import consume_named
        try:
            consume_named(self.run_dir, path, namespace="review-cell")
        except (OSError, ValueError, KeyError, TypeError) as exc:
            self.gap(f"cell provenance: {self.rel(path)} cannot be verified ({type(exc).__name__})")
            return None
        return self.read_json(path, "cell receipt")

    def cells_dir(self) -> Path:
        for attempt_dir in reversed(self._job_attempt_dirs(JOB)):
            direct = attempt_dir / "cells"
            if direct.is_dir():
                return direct
            nested = sorted(p for p in attempt_dir.glob("**/cells") if p.is_dir())
            if nested:
                return nested[-1]
        accepted_ptr = self.data / "jobs" / JOB / "accepted.json"
        if accepted_ptr.is_file():
            try:
                ptr = json.loads(accepted_ptr.read_text(encoding="utf-8"))
                handoff_rel = ptr.get("handoff_path") or ptr.get("path")
                if isinstance(handoff_rel, str):
                    handoff = json.loads((self.run_dir / handoff_rel).read_text(encoding="utf-8"))
                    attempt_rel = (handoff.get("resolving_paths") or {}).get("attempt")
                    if isinstance(attempt_rel, str):
                        scoped = self.run_dir / attempt_rel / "cells"
                        if scoped.is_dir():
                            return scoped
                attempt_id = ptr.get("attempt_id")
                if isinstance(attempt_id, str) and _SAFE_SEGMENT.match(attempt_id):
                    scoped = self.data / "jobs" / JOB / "attempts" / attempt_id / "cells"
                    if scoped.is_dir():
                        return scoped
            except (OSError, ValueError, TypeError, AttributeError):
                pass
        attempt_dirs = sorted((self.data / "jobs" / JOB / "attempts").glob("*/cells"))
        if attempt_dirs:
            return attempt_dirs[-1]
        return self.data / "jobs" / JOB / "cells"

    def cell_receipts(self, cell_id: str) -> list[tuple[Path, dict[str, Any]]]:
        if not _SAFE_SEGMENT.match(cell_id):
            return []
        directory = self.cells_dir() / cell_id
        receipts: list[tuple[Path, dict[str, Any]]] = []
        for path in sorted(directory.glob("attempt-*.json")):
            value = self.read_cell_receipt(path)
            if isinstance(value, dict):
                receipts.append((path, value))
        return receipts

    # -- model recordings ----------------------------------------------------------------------

    def recording_files(self) -> list[Path]:
        files: list[Path] = []
        seen: set[Path] = set()
        dirs: list[Path] = []
        for attempt_dir in self._job_attempt_dirs(JOB):
            dirs.append(attempt_dir / "out" / "inference_recordings")
            dirs.append(attempt_dir / "inference-recordings")
            dirs.append(attempt_dir / "out" / "inference_executions")
            dirs.append(attempt_dir / "inference-executions")
        dirs.append(self.data / "inference-recordings" / JOB)
        for directory in dirs:
            if directory.is_dir():
                for path in sorted(directory.glob("*.json")):
                    resolved = path.resolve()
                    if resolved not in seen:
                        seen.add(resolved)
                        files.append(path)
        exec_dir = self.data / "inference-executions"
        if exec_dir.is_dir():
            for path in sorted(exec_dir.rglob("*.json")):
                if path.is_file():
                    resolved = path.resolve()
                    if resolved not in seen:
                        seen.add(resolved)
                        files.append(path)
        return files

    def recording_index(self) -> dict[str, list[Path]]:
        """cell id -> recording files, found by a bounded prefix scan instead of a full parse."""
        legacy_dir = self.data / "inference-recordings" / JOB
        exec_dir = self.data / "inference-executions"
        immutable_dirs = [
            d
            for attempt_dir in self._job_attempt_dirs(JOB)
            for d in (
                attempt_dir / "out" / "inference_recordings",
                attempt_dir / "inference-recordings",
                attempt_dir / "out" / "inference_executions",
                attempt_dir / "inference-executions",
            )
            if d.is_dir()
        ]
        index: dict[str, list[Path]] = {}
        if not legacy_dir.is_dir() and not exec_dir.is_dir() and not immutable_dirs:
            self.gap(f"model recordings: {self.rel(legacy_dir)} is missing")
            return index
        for path in self.recording_files():
            try:
                with path.open("rb") as stream:
                    head = stream.read(16384)
                match = _CELL_ID.search(head)
                cell_id = match.group(1).decode("ascii") if match else None
                if cell_id is None:
                    if b'"appsec-review/model-execution-receipt/' in head and b'"cell_id"' not in head:
                        continue
                    value = json.loads(path.read_text(encoding="utf-8"))
                    if isinstance(value, Mapping) and str(value.get("schema") or "").startswith(
                        "appsec-review/model-execution-receipt/"
                     ):
                        raw_cid = value.get("cell_id") or (
                            value["request"].get("cell_id") if isinstance(value.get("request"), Mapping) else None
                        )
                        if not raw_cid:
                            continue
                        cell_id = str(raw_cid)
                    else:
                        cell_id = str(value["request"]["cell_id"])
            except (OSError, ValueError, KeyError, TypeError):
                self.gap(f"model recordings: {self.rel(path)} is unreadable or has no cell id")
                continue
            index.setdefault(cell_id, []).append(path)
        return index

    def recordings(self, paths: list[Path]) -> Iterator[tuple[Path, dict[str, Any]]]:
        for path in paths:
            value = self.read_json(path, "model recording")
            if isinstance(value, dict) and isinstance(value.get("request"), dict):
                yield path, value

    # -- review packages -----------------------------------------------------------------------

    def assembled_package(self, package_id: str) -> tuple[Path, dict[str, Any]] | None:
        from appsec_review.review_packages import published_package_directories

        if not _SAFE_SEGMENT.match(package_id):
            return None
        for job_id in (PACKAGE_ASSEMBLY_JOB, JOB):
            for attempt_dir in self._job_attempt_dirs(job_id):
                published = [directory / f"{package_id}.json" for directory in published_package_directories(attempt_dir)]
                candidates = [path for path in published if path.is_file()] or sorted(
                    attempt_dir.glob(f"**/packages/{package_id}.json"))
                for path in candidates:
                    value = self._merged_package(path, package_id)
                    if value is not None:
                        return path, value
        for path in sorted(self.data.glob(f"jobs/{JOB}/attempts/*/steps/packages/tasks/*/assembly/packages/{package_id}.json")):
            value = self._merged_package(path, package_id)
            if value is not None:
                return path, value
        return None

    def _merged_package(self, path: Path, package_id: str) -> dict[str, Any] | None:
        """The package with the context document it references; as stored when that document can't be read."""
        value = self.read_json(path, f"assembled package {package_id[:24]}")
        if not isinstance(value, dict):
            return None
        if not isinstance(value.get("unit_context"), Mapping):
            return value
        # The review package imports this module.
        from appsec_review.review.models import IntegrityError
        from appsec_review.review.packages import resolve_package_document
        try:
            return resolve_package_document(path)
        except (OSError, ValueError, KeyError, IntegrityError) as error:
            self.gap(f"assembled package {package_id[:24]}: its context document is unreadable ({type(error).__name__})")
            return value

    def review_package(self, package_id: str) -> tuple[Path, dict[str, Any]] | None:
        if not _SAFE_SEGMENT.match(package_id):
            return None
        for attempt_dir in self._job_attempt_dirs(JOB):
            for pattern in (f"out/**/{package_id}.json", f"**/findings/{package_id}.json"):
                for path in sorted(attempt_dir.glob(pattern)):
                    value = self.read_json(path, f"review package {package_id[:24]}")
                    if isinstance(value, dict):
                        return path, value
        for path in sorted(self.data.glob(f"review-packages/*/{package_id}.json")):
            value = self.read_json(path, f"review package {package_id[:24]}")
            if isinstance(value, dict):
                return path, value
        return None


def _index_event(ledger: Ledger, kind: str, subject: str, body: Mapping[str, Any]) -> None:
    if kind == "claim_proposed" and isinstance(body.get("claim"), dict):
        claim = dict(body["claim"])
        claim_id = str(claim.get("claim_id", subject))
        if claim_id not in ledger.claims:
            ledger.claim_order.append(claim_id)
        ledger.claims[claim_id] = claim
    elif kind == "relation_added" and isinstance(body.get("relation"), dict):
        relation = dict(body["relation"])
        ledger.relations.setdefault(str(relation.get("claim_id", "")), []).append(relation)
    elif kind == "state_transition":
        ledger.transitions.setdefault(subject, []).append(dict(body))
    elif kind == "duplicate_marked":
        ledger.duplicates[subject] = dict(body)
    elif kind in ("evidence_request_opened", "evidence_request_closed"):
        entry = ledger.requests.setdefault(subject, {"request_id": subject})
        entry.update({key: value for key, value in body.items()})
        entry["closed" if kind.endswith("closed") else "opened"] = True
    elif kind == "gap_recorded" and isinstance(body.get("gap"), dict):
        ledger.gaps.append(dict(body["gap"]))
    elif kind == "cell_terminal" and isinstance(body.get("cell"), dict):
        cell = dict(body["cell"])
        ledger.cells[str(cell.get("cell_id", subject))] = cell
