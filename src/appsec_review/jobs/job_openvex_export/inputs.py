"""Bounded custody checks around the authoritative accepted-review and gate projection."""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from contextlib import ExitStack, contextmanager
from contextvars import ContextVar
import hashlib
import os
from pathlib import Path, PurePosixPath
import re
import stat
import time
from typing import Any, Iterator

from appsec_review.applicability import resolved_configuration_identity
from appsec_review.runtime.artifacts import completed_instances, iter_instance_gaps
from appsec_review.runtime.configuration import configuration_snapshot, configurations_compatible
from appsec_review.config.inference_review import parse_frozen_inference_review_settings, semantic_settings_sha256
from appsec_review.indexing.store import AcceptedHandoff, accepted_handoff
from appsec_review.interchange import (
    HANDOFF_SCHEMA as JOB_HANDOFF_SCHEMA,
    OUTCOMES_SCHEMA,
    ProducerGap,
    decode_handoff,
)
from appsec_review.jobs.accepted_review import (
    HANDOFF_SCHEMA,
    REVIEW_JOB,
    accepted_handoff_binding,
    load_accepted_review,
    project_score,
)
from appsec_review.jobs.artifacts import PRECOMPUTED_PRODUCTS, SCORES_AND_FINDINGS
from appsec_review.jobs.engineering_contracts import (
    FINAL_PUBLICATION_GATE_HANDOFF_SCHEMA, FINAL_PUBLICATION_GATE_SCHEMA,
)
from appsec_review.jobs.job_final_publication_gate import classify as classifier
from appsec_review.jobs.job_final_publication_gate.verify import load_accepted_gate
from appsec_review.jobs.job_inference_security_review.schemas import SCHEMA_DIRECTORY, SchemaSet
from appsec_review.jobs.lost_jobs import lost_jobs, result_or_none
from appsec_review.retrieval.index import MANIFEST_SCHEMA, load_verified_manifest
from appsec_review.review.models import IntegrityError
from appsec_review.review.ship_block import policy_sha256
from appsec_review.stall import StallClock
from appsec_review.storage.shared import safe_path
from appsec_review.storage.validation import validation_scope

from .contracts import (
    ArtifactRef, ExportError, ExportFailureReason as Reason, ExportPhase, ExportProvenance,
    RepositoryIdentityBasis, SizedArtifactRef, SourceIdentity, VerifiedFinding, VerifiedInputs,
    canonical_bytes, json_sha256, parse_json_bytes, require_run_path,
    require_sha256, snapshot_repository_iri, validate_repository_iri,
)
from .settings import OpenVexExportSettings

GATE_JOB = "job_final_publication_gate"
INTAKE_JOB = "job_review_intake"
_SCOPE_SCHEMA = "appsec-review/inference-review-accepted-scope/1"
_PINNED_UPSTREAMS: ContextVar[Mapping[str, str] | None] = ContextVar(
    "openvex_pinned_upstreams", default=None,
)


@contextmanager
def pinned_upstream_scope(pins: Mapping[str, str]) -> Iterator[None]:
    token = _PINNED_UPSTREAMS.set(dict(pins))
    try:
        yield
    finally:
        _PINNED_UPSTREAMS.reset(token)


def _require(condition: bool, message: str, reason: Reason = Reason.SEMANTIC_INVALID,
             *, phase: ExportPhase = ExportPhase.LOAD) -> None:
    if not condition:
        raise ExportError(message, reason=reason, phase=phase)


@contextmanager
def _errors(phase: ExportPhase, reason: Reason = Reason.SEMANTIC_INVALID) -> Iterator[None]:
    try:
        yield
    except ExportError:
        raise
    except FileNotFoundError as exc:
        raise ExportError("required run-owned input is missing", reason=Reason.INPUT_MISSING, phase=phase) from exc
    except OSError as exc:
        raise ExportError("run-owned input I/O failed", reason=Reason.IO_ERROR, phase=phase) from exc
    except (ValueError, KeyError, TypeError, IntegrityError) as exc:
        raise ExportError("run-owned input verification failed", reason=reason, phase=phase) from exc
    except Exception as exc:
        raise ExportError("unexpected input verification failure", reason=Reason.INTERNAL_ERROR, phase=phase) from exc


def _ref(value: Mapping[str, Any]) -> ArtifactRef:
    return ArtifactRef(value["path"], value["sha256"])


def _references(value: Any, *, accounting: bool = False) -> Iterator[ArtifactRef]:
    pending = [value]
    while pending:
        item = pending.pop()
        if isinstance(item, Mapping):
            path = item.get("run_path", item.get("path")) if accounting else item.get("path")
            if "sha256" in item and ("path" in item or accounting and "run_path" in item) and (
                    not accounting or "run_path" in item or isinstance(path, str) and (
                        path.startswith("data/") or path.startswith("jobs/"))):
                yield ArtifactRef(path, item["sha256"])
            pending.extend(item.values())
        elif isinstance(item, (list, tuple)):
            pending.extend(item)


def _durable_inventory(inventory: tuple[SizedArtifactRef, ...]) -> tuple[SizedArtifactRef, ...]:
    """Admission pointers are bounded/reproved internally, not durable evidence bindings."""
    return tuple(reference for reference in inventory
                 if reference.path != "data/indices/accepted.json"
                 and re.fullmatch(r"data/jobs/[^/]+/latest\.json", reference.path) is None)


_MIN_JSON_INPUT_BYTES = 64 * 1024 * 1024


class BoundedInputReader:
    """Hash exact run-owned bytes; count unique paths, not repeated verification work.

    ``timeout_seconds`` limits the time between two checks, not the whole job, which takes as long as
    there are files. The reader never treats a constructor, a cached digest, or an upstream validation
    admission as proof of the current bytes.
    """

    def __init__(self, run_root: Path, settings: OpenVexExportSettings, *,
                 phase: ExportPhase = ExportPhase.LOAD,
                 seed_inventory: Sequence[SizedArtifactRef] = ()) -> None:
        self.root = Path(run_root).absolute()
        self.settings = settings
        self.phase = ExportPhase(phase)
        self._stall = StallClock(settings.timeout_seconds, lambda: time.monotonic())
        self._inventory: dict[str, SizedArtifactRef] = {}
        self._seeded_paths: set[str] = set()
        self._accepted_refs: dict[str, ArtifactRef] = {}
        self._verified_manifests: dict[tuple[str, str, str, str], dict[str, Any]] = {}
        self._verified_stamps: dict[str, tuple[int, int, int, int]] = {}
        for item in seed_inventory:
            _require(item.path in self._inventory or len(self._inventory) < self.settings.max_bindings,
                     "unique input binding bound exceeded", Reason.BOUND_EXCEEDED, phase=self.phase)
            old = self._inventory.get(item.path)
            _require(old is None or old == item, "one input path has conflicting identities",
                     Reason.IDENTITY_CONFLICT, phase=self.phase)
            self._inventory[item.path] = item
            self._seeded_paths.add(item.path)

    def check_deadline(self) -> None:
        """Fail when nothing was checked for the time limit; otherwise the time starts again."""
        _require(not self._stall.expired(), "OpenVEX input verification timed out",
                 Reason.TIMED_OUT, phase=self.phase)
        self._stall.progress()

    @contextmanager
    def upstream_verifier(self) -> Iterator[None]:
        """Time in another job's own reader doesn't count: it grows with the review and can't be cut short."""
        self._stall.pause()
        try:
            yield
        finally:
            self._stall.resume()

    def path(self, relative: str) -> Path:
        with _errors(self.phase, Reason.INPUT_TAMPERED):
            self.check_deadline()
            require_run_path(relative)
            # Windows junctions are reparse points, but need not report is_symlink().
            for parent in (*reversed(self.root.parents), self.root):
                attributes = parent.lstat()
                _require(not stat.S_ISLNK(attributes.st_mode)
                         and not getattr(attributes, "st_file_attributes", 0) & 0x400,
                         "run-root ancestry contains a link", Reason.INPUT_TAMPERED, phase=self.phase)
            candidate = safe_path(self.root, relative)
            parts = PurePosixPath(relative).parts
            current = self.root
            for idx, part in enumerate(parts):
                current /= part
                attributes = current.lstat()
                is_link = stat.S_ISLNK(attributes.st_mode) or bool(
                    getattr(attributes, "st_file_attributes", 0) & 0x400
                )
                if is_link:
                    allowed_current = (
                        (
                            len(parts) >= 4
                            and parts[0] == "jobs"
                            and idx == 3
                            and part == "current"
                            and (self.root / parts[0] / parts[1] / parts[2]).resolve()
                            in current.resolve().parents
                        )
                        or (
                            len(parts) >= 3
                            and parts[0] == "jobs"
                            and idx == 2
                            and part == "current"
                            and (self.root / parts[0] / parts[1]).resolve()
                            in current.resolve().parents
                        )
                    )
                    _require(allowed_current, "run-owned path contains a link",
                             Reason.INPUT_TAMPERED, phase=self.phase)
            return candidate

    def _read(self, relative: str, digest: str | None, *,
              retain_bytes: bool = True, declared_size: int | None = None,
              max_bytes: int | None = None) -> tuple[bytes, SizedArtifactRef]:
        from appsec_review.storage.validation import current_validation

        with _errors(self.phase, Reason.INPUT_TAMPERED):
            val = current_validation(self.root)
            snap = val.snapshot if val is not None else None
            if snap is not None and relative in snap.files:
                old = self._inventory.get(relative)
                if old is not None and digest is not None:
                    _require(old.sha256 == digest, "one input path has conflicting identities",
                             Reason.IDENTITY_CONFLICT, phase=self.phase)
                _require(old is not None or len(self._inventory) < self.settings.max_bindings,
                         "unique input binding bound exceeded", Reason.BOUND_EXCEEDED, phase=self.phase)
                rec = snap.files[relative]
                _require(max_bytes is None or rec.size_bytes <= max_bytes,
                         "JSON input exceeds its byte bound", Reason.BOUND_EXCEEDED, phase=self.phase)
                effective_expected = digest
                if digest is not None and rec.sha256 != digest:
                    pure = PurePosixPath(relative)
                    if len(pure.parts) == 5 and pure.parts[0] == "jobs" and pure.parts[4] == "status.json":
                        acc = accepted_handoff(self.root, pure.parts[1])
                        if (
                            acc is not None
                            and acc.sha256 == digest
                            and (self.root / rec.resolved_rel_path).resolve() == (self.root / acc.path).resolve()
                        ):
                            effective_expected = rec.sha256
                try:
                    verified = snap.verify_run_file(
                        relative, expected_sha256=effective_expected, expected_size=declared_size
                    )
                except FileNotFoundError as exc:
                    raise ExportError(
                        "required run-owned input is missing",
                        reason=Reason.INPUT_MISSING,
                        phase=self.phase,
                    ) from exc
                except ValueError as exc:
                    raise ExportError(
                        str(exc),
                        reason=Reason.INPUT_TAMPERED,
                        phase=self.phase,
                    ) from exc
                if verified is not None:
                    vpath, vrec = verified
                    effective_sha = digest if (digest is not None and effective_expected == vrec.sha256) else vrec.sha256
                    if not retain_bytes:
                        st_now = vpath.stat()
                        measured = SizedArtifactRef(relative, effective_sha, vrec.size_bytes)
                        _require(old is None or old == measured, "input changed during verification",
                                 Reason.INPUT_TAMPERED, phase=self.phase)
                        if old is None:
                            self._inventory[relative] = measured
                        self._verified_stamps[relative] = self._stamp(st_now)
                        self.check_deadline()
                        return b"", measured
                    chunks_fast: list[bytes] = []
                    read_total = 0
                    with vpath.open("rb") as stream:
                        opened_st = os.fstat(stream.fileno())
                        _require(stat.S_ISREG(opened_st.st_mode), "input is not a regular file",
                                 Reason.INPUT_TAMPERED, phase=self.phase)
                        while True:
                            self.check_deadline()
                            chunk = stream.read(65536)
                            if not chunk:
                                break
                            read_total += len(chunk)
                            _require(max_bytes is None or read_total <= max_bytes,
                                     "JSON input exceeds its byte bound", Reason.BOUND_EXCEEDED, phase=self.phase)
                            chunks_fast.append(chunk)
                        after_st = os.fstat(stream.fileno())
                    if (
                        read_total == vrec.size_bytes
                        and vrec.matches_stat(opened_st)
                        and vrec.matches_stat(after_st)
                    ):
                        measured = SizedArtifactRef(relative, effective_sha, vrec.size_bytes)
                        _require(old is None or old == measured, "input changed during verification",
                                 Reason.INPUT_TAMPERED, phase=self.phase)
                        if old is None:
                            self._inventory[relative] = measured
                        self._verified_stamps[relative] = self._stamp(after_st)
                        self.check_deadline()
                        return b"".join(chunks_fast), measured
            path = self.path(relative)
            before = path.stat()
            _require(stat.S_ISREG(before.st_mode), "input is not a regular file",
                     Reason.INPUT_TAMPERED, phase=self.phase)
            _require(max_bytes is None or before.st_size <= max_bytes,
                     "JSON input exceeds its byte bound", Reason.BOUND_EXCEEDED, phase=self.phase)
            old = self._inventory.get(relative)
            if old is not None and digest is not None:
                _require(old.sha256 == digest, "one input path has conflicting identities",
                         Reason.IDENTITY_CONFLICT, phase=self.phase)
            _require(old is not None or len(self._inventory) < self.settings.max_bindings,
                     "unique input binding bound exceeded", Reason.BOUND_EXCEEDED, phase=self.phase)
            chunks: list[bytes] = []
            size = 0
            hasher = hashlib.sha256()
            with path.open("rb") as stream:
                opened = os.fstat(stream.fileno())
                _require(stat.S_ISREG(opened.st_mode) and self._stamp(opened) == self._stamp(before),
                         "input changed while opening", Reason.INPUT_TAMPERED, phase=self.phase)
                while True:
                    self.check_deadline()
                    chunk = stream.read(65536)
                    if not chunk:
                        break
                    size += len(chunk)
                    _require(max_bytes is None or size <= max_bytes,
                             "JSON input exceeds its byte bound", Reason.BOUND_EXCEEDED, phase=self.phase)
                    if retain_bytes:
                        chunks.append(chunk)
                    hasher.update(chunk)
                after = os.fstat(stream.fileno())
            _require(self._stamp(before) == self._stamp(after)
                     == self._stamp(self.path(relative).stat()) and size == after.st_size,
                     "input changed while reading", Reason.INPUT_TAMPERED, phase=self.phase)
            payload = b"".join(chunks)
            actual = hasher.hexdigest()
            effective_digest = actual
            if digest is not None and actual != digest:
                pure = PurePosixPath(relative)
                if len(pure.parts) == 5 and pure.parts[0] == "jobs" and pure.parts[4] == "status.json":
                    acc = accepted_handoff(self.root, pure.parts[1])
                    if (
                        acc is not None
                        and acc.sha256 == digest
                        and path.resolve() == (self.root / acc.path).resolve()
                    ):
                        effective_digest = digest
            _require(digest is None or effective_digest == digest, "input digest does not match accepted bytes",
                     Reason.INPUT_TAMPERED, phase=self.phase)
            actual = effective_digest
            _require(declared_size is None or declared_size == size, "declared input size disagrees with bytes",
                     Reason.INPUT_TAMPERED, phase=self.phase)
            measured = SizedArtifactRef(relative, actual, size)
            _require(old is None or old == measured, "input changed during verification",
                     Reason.INPUT_TAMPERED, phase=self.phase)
            if old is None:
                self._inventory[relative] = measured
            self._verified_stamps[relative] = self._stamp(after)
            self.check_deadline()
            return payload, measured

    @staticmethod
    def _stamp(value: os.stat_result) -> tuple[int, int, int, int]:
        # Windows path-stat and descriptor-stat disagree about legacy st_ctime.
        return value.st_dev, value.st_ino, value.st_size, value.st_mtime_ns

    def pin(self, relative: str) -> SizedArtifactRef:
        return self._read(relative, None, retain_bytes=False)[1]

    def read(self, reference: ArtifactRef) -> bytes:
        return self._read(reference.path, reference.sha256, declared_size=(
            reference.size_bytes if isinstance(reference, SizedArtifactRef) else None))[0]

    def verify(self, reference: ArtifactRef) -> None:
        declared_size = reference.size_bytes if isinstance(reference, SizedArtifactRef) else None
        old = self._inventory.get(reference.path)
        stamped = self._verified_stamps.get(reference.path)
        if old is not None and stamped is not None:
            with _errors(self.phase, Reason.INPUT_TAMPERED):
                path = self.path(reference.path)
                before = path.stat()
                _require(stat.S_ISREG(before.st_mode), "input is not a regular file",
                         Reason.INPUT_TAMPERED, phase=self.phase)
                _require(old.sha256 == reference.sha256, "one input path has conflicting identities",
                         Reason.IDENTITY_CONFLICT, phase=self.phase)
                _require(declared_size is None or declared_size == old.size_bytes,
                         "declared input size disagrees with bytes",
                         Reason.INPUT_TAMPERED, phase=self.phase)
                if stamped == self._stamp(before):
                    self.check_deadline()
                    return
        self._read(reference.path, reference.sha256, retain_bytes=False, declared_size=declared_size)

    def json(self, reference: ArtifactRef, *, max_bytes: int | None = None) -> dict[str, Any]:
        limit = max_bytes if max_bytes is not None else max(self.settings.max_manifest_bytes, _MIN_JSON_INPUT_BYTES)
        payload = self._read(
            reference.path, reference.sha256, max_bytes=limit,
            declared_size=reference.size_bytes if isinstance(reference, SizedArtifactRef) else None,
        )[0]
        with _errors(self.phase, Reason.SCHEMA_INVALID):
            return parse_json_bytes(payload, max_bytes=limit)

    @property
    def inventory(self) -> tuple[SizedArtifactRef, ...]:
        return tuple(self._inventory[key] for key in sorted(self._inventory))

    def reprove(self, *, skip_seeded: bool = False) -> None:
        self._verified_stamps.clear()
        for reference in self.inventory:
            if skip_seeded and reference.path in self._seeded_paths:
                continue
            self.verify(reference)
        pins = _PINNED_UPSTREAMS.get()
        for job, reference in self._accepted_refs.items():
            if pins is not None:
                _require(pins.get(job) == reference.sha256,
                         "accepted input identity changed during verification",
                         Reason.INPUT_TAMPERED, phase=self.phase)
                self.verify(reference)
                continue
            if reference.path.startswith("jobs/"):
                with _errors(self.phase, Reason.INPUT_TAMPERED):
                    bound = accepted_handoff_binding(self.root, job)
                _require(bound is not None
                         and (bound[0].path, bound[0].sha256) == (reference.path, reference.sha256),
                         "accepted input identity changed during verification",
                         Reason.INPUT_TAMPERED, phase=self.phase)
                continue
            _require(not (self.root / f"data/jobs/{job}/latest.json").is_symlink(),
                     "accepted pointer is a symbolic link", Reason.INPUT_TAMPERED, phase=self.phase)
            self.path(f"data/jobs/{job}/latest.json")
            with _errors(self.phase, Reason.INPUT_TAMPERED):
                current = accepted_handoff(self.root, job)
            _require(current is not None and (current.path, current.sha256) == (reference.path, reference.sha256),
                     "accepted input identity changed during verification", Reason.INPUT_TAMPERED, phase=self.phase)


def _published(handoff: Mapping[str, Any], unit: str) -> Mapping[str, Any]:
    result = handoff["outputs"][unit]
    _require(isinstance(result, Mapping), "accepted job output is not an object")
    return result


def _preflight_handoff(reader: BoundedInputReader, handoff: Mapping[str, Any]) -> None:
    """Bound envelope accounting before the shared authority follows any of its references."""
    pinned = {raw["path"]: SizedArtifactRef.from_mapping(raw) for raw in handoff["artifacts"]}
    for reference in pinned.values():
        reader.verify(reference)
    attempt = handoff["resolving_paths"]["attempt"]
    require_run_path(attempt)
    pending = [attempt + "/claim.json", handoff["resolving_paths"]["result"], handoff["outcomes"]["path"]]
    pending.extend(name for name in pinned if re.fullmatch(
        r"data/jobs/[^/]+/attempts/[^/]+/shared/[^/]+/[^/]+\.json", name))
    seen: set[str] = set()
    while pending:
        reader.check_deadline()
        name = pending.pop()
        if name in seen:
            continue
        seen.add(name)
        _require(name in pinned, "handoff accounting reference is not among its artifacts",
                 Reason.IDENTITY_CONFLICT, phase=reader.phase)
        document = reader.json(pinned[name])
        for reference in _references(document, accounting=True):
            reader.verify(reference)
        if name == attempt + "/claim.json":
            outcomes = reader.json(pinned[handoff["outcomes"]["path"]])
            unit_ids = document.get("unit_ids", [unit["unit_id"] for unit in outcomes["units"]])
            for unit_id in unit_ids:
                _require(isinstance(unit_id, str)
                         and re.fullmatch(r"[a-zA-Z0-9_]+\.[a-zA-Z0-9_]+", unit_id) is not None,
                         "unsafe handoff unit identity", Reason.IDENTITY_CONFLICT, phase=reader.phase)
                step, task = unit_id.split(".")
                base = f"{attempt}/steps/{step}/tasks/{task}"
                pending.append(base + "/status.json")
        elif name.endswith("/status.json"):
            if document["status"] == "SUCCEEDED":
                result = name.removesuffix("/status.json") + "/result.json"
                _require(result in pinned and pinned[result].sha256 == document["result_sha256"],
                         "task result is not bound to its terminal receipt",
                         Reason.IDENTITY_CONFLICT, phase=reader.phase)
                pending.append(result)
    if handoff["input_manifest"] is not None:
        _manifest(reader, _ref(handoff["input_manifest"]), reader.root.name, handoff["target_snapshot"])


def _verify_envelope_accounting(reader: BoundedInputReader, handoff: Mapping[str, Any]) -> None:
    """Verify common-envelope claim and task-outcome accounting from pinned attempt receipts."""
    pinned = {raw["path"]: SizedArtifactRef.from_mapping(raw) for raw in handoff["artifacts"]}
    attempt = handoff["resolving_paths"]["attempt"]
    claim = reader.json(pinned[attempt + "/claim.json"])
    outcomes = reader.json(pinned[handoff["outcomes"]["path"]])
    if outcomes.get("schema") != OUTCOMES_SCHEMA:
        raise ValueError("task outcomes differ from supported outcomes schema")
    if "run_id" in claim and claim["run_id"] != handoff["run_id"]:
        raise ValueError("claim run identity differs from handoff")
    if "job_id" in claim and claim["job_id"] != handoff["job_id"]:
        raise ValueError("claim job identity differs from handoff")
    if "upstream_handoffs" in claim and claim["upstream_handoffs"] != handoff.get("upstream_handoff_sha256"):
        raise ValueError("claim upstream handoffs differ from handoff")
    for snap_key in ("source_fingerprint", "evidence_target_snapshot"):
        if snap_key in claim and snap_key in handoff and claim[snap_key] != handoff[snap_key]:
            raise ValueError("claim evidence identity differs from handoff")
    target_snap = handoff.get("target_snapshot")
    if target_snap is not None:
        if handoff.get("source_fingerprint") not in (None, "none", target_snap):
            raise ValueError("handoff evidence identity differs from target snapshot")
        if claim.get("source_fingerprint") not in (None, "none", target_snap):
            raise ValueError("claim evidence identity differs from target snapshot")
        if outcomes.get("target_snapshot") not in (None, target_snap):
            raise ValueError("outcomes evidence identity differs from target snapshot")
    if "evidence_target_snapshot" in claim or "source_fingerprint" in claim:
        claim_ev = claim.get("evidence_target_snapshot", claim.get("source_fingerprint"))
        handoff_ev = handoff.get("evidence_target_snapshot")
        if handoff_ev in (None, "", "none"):
            handoff_ev = handoff.get("target_snapshot") or handoff.get("source_fingerprint")
        if claim_ev is not None and claim_ev != handoff_ev:
            raise ValueError("claim evidence identity differs from handoff")
    resolved_cfg_sha = handoff.get("resolved_config_sha256")
    if isinstance(resolved_cfg_sha, str):
        claim_cfg = claim.get("configuration_sha256", claim.get("resolved_config_sha256"))
        if claim_cfg is not None and claim_cfg != resolved_cfg_sha:
            raise ValueError("claim configuration identity differs from handoff")
        if (reader.root / "data/configuration/manifest.json").is_file():
            from appsec_review.runtime.configuration import configuration_directory
            cfg_dir = configuration_directory(reader.root, resolved_cfg_sha)
            resolved_cfg_file = cfg_dir / "resolved.json"
            if not resolved_cfg_file.is_file() or hashlib.sha256(resolved_cfg_file.read_bytes()).hexdigest() != resolved_cfg_sha:
                raise ValueError("frozen configuration bytes disagree with handoff identity")
    if outcomes.get("coverage") != handoff.get("coverage"):
        raise ValueError("task outcomes differ from handoff coverage")
    units = outcomes.get("units")
    top_gaps = outcomes.get("gaps", ())
    if not isinstance(units, list) or not isinstance(top_gaps, list):
        raise ValueError("task outcomes differ from expected unit/gap lists")
    known_gap_ids = {
        gap["gap_id"] for gap in top_gaps if isinstance(gap, Mapping) and isinstance(gap.get("gap_id"), str)
    }
    coverage = outcomes.get("coverage") or {}
    if coverage.get("gap_count") != len(top_gaps):
        raise ValueError("task outcomes differ from recorded gap count")
    all_succeeded = True
    unit_dispositions: set[str] = set()
    for row in units:
        if not isinstance(row, Mapping):
            raise ValueError("task outcomes differ from unit record schema")
        unit_id = row.get("unit_id")
        if not isinstance(unit_id, str) or "." not in unit_id:
            raise ValueError("task outcomes differ from valid unit identity")
        step, task = unit_id.split(".", 1)
        base = f"{attempt}/steps/{step}/tasks/{task}"
        status_doc = reader.json(pinned[base + "/status.json"])
        exec_status = row.get("execution_status")
        if status_doc.get("status") != exec_status:
            raise ValueError("task outcomes differ from unit status receipt")
        row_gap_ids = row.get("gap_ids", ())
        if not isinstance(row_gap_ids, list) or not set(row_gap_ids) <= known_gap_ids:
            raise ValueError("task outcomes differ from unit gap_ids")
        disp = row.get("coverage_disposition")
        if isinstance(disp, str):
            unit_dispositions.add(disp)
        if exec_status != "SUCCEEDED":
            all_succeeded = False
        else:
            res_doc = reader.json(pinned[base + "/result.json"])
            res_gaps = res_doc.get("gaps", ())
            if isinstance(res_gaps, list) and len(res_gaps) > len(row_gap_ids):
                raise ValueError("task outcomes differ from unit result gaps")
    if len(top_gaps) > 0 and coverage.get("disposition") == "complete":
        raise ValueError("task outcomes differ from partial gap disposition")
    if (
        all_succeeded
        and len(top_gaps) == 0
        and unit_dispositions
        and unit_dispositions == {"complete"}
        and coverage.get("disposition") != "complete"
    ):
        raise ValueError("task outcomes differ from complete disposition")


def _read_legacy_pointer(reader: BoundedInputReader, job: str, *, optional: bool) -> ArtifactRef | None:
    pointer_rel = f"data/jobs/{job}/latest.json"
    _require(not (reader.root / pointer_rel).is_symlink(),
             "accepted pointer is a symbolic link", Reason.INPUT_TAMPERED, phase=reader.phase)
    try:
        pointer_path = reader.path(pointer_rel)
    except ExportError as exc:
        if optional and exc.reason == Reason.INPUT_MISSING:
            return None
        raise
    try:
        st = pointer_path.stat()
    except FileNotFoundError as exc:
        if optional:
            return None
        raise ExportError("required run-owned input is missing",
                          reason=Reason.INPUT_MISSING, phase=reader.phase) from exc
    except OSError as exc:
        raise ExportError("run-owned input I/O failed",
                          reason=Reason.IO_ERROR, phase=reader.phase) from exc
    _require(stat.S_ISREG(st.st_mode), "accepted pointer is not a regular file",
             Reason.INPUT_TAMPERED, phase=reader.phase)
    try:
        raw_bytes = pointer_path.read_bytes()
    except OSError as exc:
        raise ExportError("run-owned input I/O failed",
                          reason=Reason.IO_ERROR, phase=reader.phase) from exc
    try:
        pointer = parse_json_bytes(raw_bytes, max_bytes=65536)
        raw_handoff_path = pointer["handoff_path"]
        raw_handoff_sha = pointer["handoff_sha256"]
    except (ValueError, KeyError, TypeError) as exc:
        raise ExportError("accepted pointer is malformed",
                          reason=Reason.INPUT_TAMPERED, phase=reader.phase) from exc
    with _errors(reader.phase, Reason.SEMANTIC_INVALID):
        handoff_path = require_run_path(raw_handoff_path)
    try:
        handoff_sha = require_sha256(raw_handoff_sha)
    except (ValueError, TypeError) as exc:
        raise ExportError("accepted pointer is malformed",
                          reason=Reason.INPUT_TAMPERED, phase=reader.phase) from exc
    return ArtifactRef(handoff_path, handoff_sha)


def _find_pinned_legacy_handoff(reader: BoundedInputReader, job: str, expected_sha256: str) -> ArtifactRef:
    pointer_rel = f"data/jobs/{job}/latest.json"
    if (reader.root / pointer_rel).is_file() and not (reader.root / pointer_rel).is_symlink():
        cand = _read_legacy_pointer(reader, job, optional=True)
        if cand is not None and cand.sha256 == expected_sha256:
            return cand
    attempts_dir = reader.root / "data" / "jobs" / job / "attempts"
    if attempts_dir.is_dir():
        with os.scandir(attempts_dir) as it:
            for entry in sorted(it, key=lambda e: e.name):
                cand_file = Path(entry.path) / "handoff.json"
                if cand_file.is_file() and not cand_file.is_symlink():
                    digest = hashlib.sha256(cand_file.read_bytes()).hexdigest()
                    if digest == expected_sha256:
                        rel = cand_file.relative_to(reader.root).as_posix()
                        return ArtifactRef(rel, expected_sha256)
    raise ExportError("pinned upstream handoff is missing",
                      reason=Reason.INPUT_MISSING, phase=reader.phase)


def _accepted_immutable(
    reader: BoundedInputReader, job: str, pins: Mapping[str, str] | None, *, optional: bool,
) -> AcceptedHandoff | None:
    if pins is not None and job not in pins:
        if optional:
            return None
        raise ExportError("pinned upstream missing", reason=Reason.INPUT_MISSING, phase=reader.phase)
    with _errors(reader.phase, Reason.INPUT_TAMPERED):
        bound = accepted_handoff_binding(reader.root, job)
    if optional:
        bound = result_or_none(bound)
    if bound is None:
        if optional:
            return None
        raise ExportError("required accepted job missing", reason=Reason.INPUT_MISSING, phase=reader.phase)
    aligned, ref_dict = bound
    if pins is not None and ref_dict["sha256"] != pins[job]:
        raise ExportError("accepted upstream changed from pinned digest",
                          reason=Reason.INPUT_STALE, phase=reader.phase)
    reference = ArtifactRef(ref_dict["path"], ref_dict["sha256"])
    reader._accepted_refs[job] = reference
    reader.json(reference)
    handoff = aligned.handoff
    _require(handoff.get("run_id") == reader.root.name,
             "job handoff belongs to another run", Reason.IDENTITY_CONFLICT, phase=reader.phase)
    _require(handoff.get("job_id") == job,
             "job handoff is not accepted for the required job", Reason.IDENTITY_CONFLICT, phase=reader.phase)
    raw_artifacts = handoff.get("artifacts", ())
    _require(isinstance(raw_artifacts, list), "common handoff artifacts are not an array",
             Reason.SCHEMA_INVALID, phase=reader.phase)
    _require(len(raw_artifacts) <= reader.settings.max_bindings,
             "common handoff artifact bound exceeded", Reason.BOUND_EXCEEDED, phase=reader.phase)
    attempt_rel = (handoff.get("resolving_paths") or {}).get("attempt")
    if isinstance(attempt_rel, str) and attempt_rel:
        for meta_name in ("status.json", "claim.json"):
            meta_rel = f"{attempt_rel}/{meta_name}"
            if (reader.root / meta_rel).is_file():
                reader.json(reader.pin(meta_rel).reference)
    for raw in raw_artifacts:
        reader.verify(SizedArtifactRef.from_mapping(raw))
    reader.check_deadline()
    if pins is None:
        with _errors(reader.phase, Reason.INPUT_TAMPERED):
            rechecked = accepted_handoff_binding(reader.root, job)
        _require(rechecked is not None
                 and (rechecked[0].path, rechecked[0].sha256) == (reference.path, reference.sha256),
                 "accepted job changed during verification", Reason.INPUT_STALE, phase=reader.phase)
    reader.verify(reference)
    return aligned


def _accepted(reader: BoundedInputReader, job: str, *, optional: bool = False) -> AcceptedHandoff | None:
    pins = _PINNED_UPSTREAMS.get()
    legacy_latest = reader.root / f"data/jobs/{job}/latest.json"
    if not legacy_latest.exists() and not legacy_latest.is_symlink() and (reader.root / "jobs" / job).is_dir():
        return _accepted_immutable(reader, job, pins, optional=optional)

    if pins is None:
        reference = _read_legacy_pointer(reader, job, optional=optional)
        if reference is None:
            return None
    else:
        expected_sha = pins.get(job)
        if expected_sha is None:
            if optional:
                return None
            raise ExportError("pinned upstream missing", reason=Reason.INPUT_MISSING, phase=reader.phase)
        reference = _find_pinned_legacy_handoff(reader, job, expected_sha)

    reader._accepted_refs[job] = reference
    _require(reference.path.startswith(f"data/jobs/{job}/attempts/"),
             "accepted pointer belongs to another job", Reason.INPUT_TAMPERED, phase=reader.phase)
    handoff = reader.json(reference)
    try:
        if handoff.get("schema") != JOB_HANDOFF_SCHEMA:
            raise ValueError("unsupported common job handoff schema")
        if handoff.get("status") != "ACCEPTED" or handoff.get("job_id") != job:
            raise ValueError("job handoff is not accepted for the required job")
        if handoff.get("run_id") != reader.root.name:
            raise ValueError("job handoff belongs to another run")
        if not isinstance(handoff.get("artifacts"), list):
            raise ValueError("common handoff artifacts are not an array")
        handoff = decode_handoff(handoff, run_id=reader.root.name, job_id=job)
    except ValueError as inner_exc:
        try:
            raise ValueError("accepted upstream schema verification failed") from inner_exc
        except ValueError as outer_exc:
            raise ExportError("accepted upstream verification failed",
                              reason=Reason.SCHEMA_INVALID, phase=reader.phase) from outer_exc
    _require(len(handoff["artifacts"]) <= reader.settings.max_bindings,
             "common handoff artifact bound exceeded", Reason.BOUND_EXCEEDED, phase=reader.phase)
    _preflight_handoff(reader, handoff)
    try:
        _verify_envelope_accounting(reader, handoff)
    except ValueError as exc:
        raise ExportError("accepted upstream verification failed",
                          reason=Reason.INPUT_TAMPERED, phase=reader.phase) from exc
    reader.check_deadline()
    if pins is None:
        with _errors(reader.phase, Reason.INPUT_TAMPERED):
            accepted = accepted_handoff(reader.root, job)
        reader.check_deadline()
        _require(accepted is not None, "accepted job handoff disappeared",
                 Reason.INPUT_STALE, phase=reader.phase)
        assert accepted is not None
        _require((accepted.path, accepted.sha256) == (reference.path, reference.sha256)
                 and canonical_bytes(accepted.handoff) == canonical_bytes(handoff),
                 "accepted job changed during verification", Reason.INPUT_STALE, phase=reader.phase)
    else:
        accepted = AcceptedHandoff(
            job_id=job, handoff=handoff, sha256=reference.sha256, path=reference.path,
        )
    reader.verify(reference)
    return accepted


def compatible_settings(original: OpenVexExportSettings, requested: OpenVexExportSettings) -> bool:
    from appsec_review.config.operational import configuration_compatible
    return configuration_compatible(
        {"jobs": {"job_openvex_export": {"settings": original.to_mapping()}}},
        {"jobs": {"job_openvex_export": {"settings": requested.to_mapping()}}},
    )


def _pin_configuration_snapshot(
    reader: BoundedInputReader, expected_sha256: str | None = None, *,
    missing_reason: Reason = Reason.INPUT_STALE,
    missing_message: str = "accepted handoff uses another frozen configuration",
    record_in_inventory: bool = True,
) -> tuple[ArtifactRef, ArtifactRef, dict[str, Any]]:
    base_manifest_ref = reader.pin("data/configuration/manifest.json").reference
    base_manifest = reader.json(base_manifest_ref)
    base_ref = ArtifactRef("data/configuration/resolved.json", base_manifest["resolved_sha256"])
    base_resolved = reader.json(base_ref)
    reader.check_deadline()
    with _errors(reader.phase, Reason.INPUT_TAMPERED):
        _require(resolved_configuration_identity(reader.root) == base_ref.sha256,
                 "resolved configuration identity changed", Reason.INPUT_TAMPERED, phase=reader.phase)
    if expected_sha256 is None or expected_sha256 == base_ref.sha256:
        return base_manifest_ref, base_ref, base_resolved
    _require(isinstance(expected_sha256, str) and re.fullmatch(r"[0-9a-f]{64}", expected_sha256) is not None,
             missing_message, missing_reason, phase=reader.phase)
    assert isinstance(expected_sha256, str)
    rev_prefix = f"data/configuration/revisions/{expected_sha256}"
    try:
        reader.path(f"{rev_prefix}/manifest.json")
    except ExportError as exc:
        if exc.reason == Reason.INPUT_MISSING:
            raise ExportError(missing_message, reason=missing_reason, phase=reader.phase) from exc
        raise
    with _errors(reader.phase, Reason.INPUT_TAMPERED):
        snapshot = configuration_snapshot(reader.root, expected_sha256)
    if record_in_inventory:
        rev_manifest_ref = reader.pin(f"{rev_prefix}/manifest.json").reference
        rev_manifest = reader.json(rev_manifest_ref)
        _require(rev_manifest.get("resolved_sha256") == expected_sha256,
                 "configuration revision manifest disagrees with its identity",
                 Reason.INPUT_TAMPERED, phase=reader.phase)
        rev_ref = ArtifactRef(f"{rev_prefix}/resolved.json", expected_sha256)
        rev_resolved = reader.json(rev_ref)
    else:
        rev_manifest_ref = ArtifactRef(
            f"{rev_prefix}/manifest.json",
            hashlib.sha256((reader.root / f"{rev_prefix}/manifest.json").read_bytes()).hexdigest(),
        )
        rev_ref = ArtifactRef(f"{rev_prefix}/resolved.json", expected_sha256)
        rev_resolved = dict(snapshot.document)
    reader.check_deadline()
    return rev_manifest_ref, rev_ref, rev_resolved


def _require_compatible_configurations(
    reader: BoundedInputReader, candidate_sha256: str | None, reference_sha256: str, *,
    message: str, reason: Reason = Reason.INPUT_STALE, record_in_inventory: bool = True,
) -> tuple[ArtifactRef, ArtifactRef, dict[str, Any]]:
    _require(isinstance(candidate_sha256, str) and re.fullmatch(r"[0-9a-f]{64}", candidate_sha256) is not None,
             message, reason, phase=reader.phase)
    _, ref_config, _ = _pin_configuration_snapshot(
        reader, reference_sha256, missing_reason=reason, missing_message=message,
        record_in_inventory=False,
    )
    manifest_ref, config_ref, resolved = _pin_configuration_snapshot(
        reader, candidate_sha256, missing_reason=reason, missing_message=message,
        record_in_inventory=record_in_inventory,
    )
    if config_ref.sha256 != ref_config.sha256:
        with _errors(reader.phase, Reason.INPUT_TAMPERED):
            compatible = configurations_compatible(reader.root, config_ref.sha256, ref_config.sha256)
        _require(compatible, message, reason, phase=reader.phase)
    return manifest_ref, config_ref, resolved


def _validate_export_configuration(
    reader: BoundedInputReader, resolved: Mapping[str, Any], settings: OpenVexExportSettings,
) -> None:
    jobs = resolved["jobs"]
    with _errors(reader.phase, Reason.CONFIGURATION_INVALID):
        frozen = OpenVexExportSettings.from_frozen_mapping(jobs["job_openvex_export"]["settings"])
        frozen.require_enabled()
        frozen.validate_prerequisites(gate_enabled=jobs[GATE_JOB]["settings"]["enabled"],
                                      review_enabled=REVIEW_JOB in jobs)
    _require(compatible_settings(frozen, settings), "export settings differ from immutable run configuration",
             Reason.CONFIGURATION_INVALID, phase=reader.phase)


def _review_policy_digests(reader: BoundedInputReader, resolved: Mapping[str, Any]) -> tuple[str, str]:
    with _errors(reader.phase, Reason.CONFIGURATION_INVALID):
        review_settings = parse_frozen_inference_review_settings(resolved["jobs"][REVIEW_JOB]["settings"])
    semantic = semantic_settings_sha256(review_settings)
    policy = policy_sha256(review_settings.ship_block,
                          review_settings.verification.require_distinct_model_for_ship_blocking)
    return semantic, policy


def _configuration(
    reader: BoundedInputReader, settings: OpenVexExportSettings, *, expected_sha256: str | None = None,
) -> tuple[ArtifactRef, ArtifactRef, dict[str, Any]]:
    base_manifest_ref, base_ref, base_resolved = _pin_configuration_snapshot(reader)
    if expected_sha256 is not None and expected_sha256 != base_ref.sha256:
        _, _, export_resolved = _require_compatible_configurations(
            reader, expected_sha256, base_ref.sha256,
            message="export settings differ from immutable run configuration",
            reason=Reason.CONFIGURATION_INVALID,
            record_in_inventory=False,
        )
        _validate_export_configuration(reader, export_resolved, settings)
    else:
        _validate_export_configuration(reader, base_resolved, settings)
    reader.check_deadline()
    return base_manifest_ref, base_ref, base_resolved


def _preflight_review(reader: BoundedInputReader, handoff: Mapping[str, Any]
                      ) -> tuple[ArtifactRef, dict[str, Any], ArtifactRef, dict[str, Any]]:
    review_ref = _ref(_published(handoff, "publication.publish_handoff")["artifact"])
    review = reader.json(review_ref)
    _require(review.get("schema") == HANDOFF_SCHEMA, "unsupported review handoff schema", Reason.SCHEMA_INVALID)
    _require(review["run_id"] == reader.root.name, "review belongs to another run", Reason.IDENTITY_CONFLICT)
    _require(len(review["finding_packages"]) <= reader.settings.max_packages,
             "finding package bound exceeded", Reason.BOUND_EXCEEDED)
    scope_ref = _ref(_published(handoff, "scope.accept_manifest")["artifact"])
    scope = reader.json(scope_ref)
    for lane in ("lead", "hunt"):
        lane_ref = _ref(_published(handoff, f"packages.assemble_{lane}_packages")["artifact"])
        lane_doc = reader.json(lane_ref)
        manifest_ref = _ref(lane_doc["package_manifest"])
        package_manifest = reader.json(manifest_ref)
        for entry in package_manifest["packages"]:
            package_id = entry["package_id"]
            _require(isinstance(package_id, str) and re.fullmatch(r"[a-z][a-z0-9_-]*-[0-9a-f]{64}", package_id)
                     is not None, "unsafe review-package identity", Reason.IDENTITY_CONFLICT)
            name = (PurePosixPath(manifest_ref.path).parent / "packages" / f"{package_id}.json").as_posix()
            reader.json(ArtifactRef(name, entry["sha256"]))
        for reference in lane_doc["packages"]:
            reader.json(_ref(reference))
    receipt_ref = _ref(_published(handoff, "publication.publish_claim_ledger")["artifact"])
    receipt = reader.json(receipt_ref)
    directory = PurePosixPath(receipt_ref.path).parent
    reader.verify(ArtifactRef((directory / "claim-ledger.jsonl").as_posix(), receipt["ledger_sha256"]))
    projection = reader.json(ArtifactRef((directory / "projection.json").as_posix(), receipt["projection_file_sha256"]))
    chain_manifest = reader.json(_ref(review["attack_chain_manifest"]))
    chains = projection.get("attack_chains", {})
    cited: dict[ArtifactRef, None] = {}
    for item in chain_manifest["items"]:
        published = reader.json(_ref(item["artifact"]))
        if "cells" in chains.get(item.get("chain_id"), ()):      # the ledger row names the edges, this file has them
            cited.update(dict.fromkeys(_references([published["proposal"], published["challenges"]])))
    for reference in (*_references(chains), *cited):
        # Run 2026-11-16-0005: derived continuity (attack-chain-continuity/2) cites the accepted build's link
        # database and compile database as bound files; the link database is a JSON array and neither is a
        # review-owned object. Every cited file is still hash-bound; only the review's own JSON is parsed.
        if reference.path.startswith(f"data/jobs/{REVIEW_JOB}/") and reference.path.endswith(".json"):
            reader.json(reference)
        else:
            reader.verify(reference)
    pinned_paths = {raw["path"] for raw in handoff["artifacts"]}
    attempt_prefix = handoff["resolving_paths"]["attempt"]
    require_run_path(attempt_prefix)
    for view in chains.values():
        cell_ids = view["cells"] if "cells" in view else [
            actor["conversation_id"]
            for actor in (view["proposal"]["composer"], *(item["actor"] for item in view["challenges"]))]
        for cell_id in cell_ids:
            _require(isinstance(cell_id, str) and re.fullmatch(r"[a-zA-Z0-9_-]+", cell_id) is not None,
                     "unsafe chain cell identity", Reason.IDENTITY_CONFLICT)
            for record in projection["cells"].get(cell_id, ()):
                if record["receipt_sha256"] is not None:
                    _require(type(record["attempts"]) is int and record["attempts"] > 0,
                             "unsafe chain receipt attempt", Reason.IDENTITY_CONFLICT)
                    attempt_cell = f"{attempt_prefix}/cells/{cell_id}/attempt-{record['attempts']}.json"
                    legacy_cell = f"data/jobs/{REVIEW_JOB}/cells/{cell_id}/attempt-{record['attempts']}.json"
                    if attempt_cell in pinned_paths or (
                        legacy_cell not in pinned_paths and (reader.root / attempt_cell).is_file()
                    ):
                        name = attempt_cell
                    else:
                        name = legacy_cell
                    reader.json(ArtifactRef(name, record["receipt_sha256"]))
    reader.json(_ref(review["coverage_matrix"]))
    for shard in review["shards"]:
        reader.verify(_ref(shard))
    finding_root = PurePosixPath(review_ref.path).parent / "findings"
    score_root = PurePosixPath(_ref(_published(handoff, "scoring.score_claims")["artifact"]).path).parent / "scores"
    for entries, key, prefix, directory in (
        (review["finding_packages"], "finding_package_id", "finding", finding_root),
        (review["score_packages"], "score_id", "score", score_root),
    ):
        identities: set[str] = set()
        for entry in entries:
            identity = entry[key]
            _require(isinstance(identity, str) and re.fullmatch(rf"{prefix}-[0-9a-f]{{64}}", identity) is not None
                     and identity not in identities, "duplicate or invalid review package identity",
                     Reason.IDENTITY_CONFLICT)
            identities.add(identity)
            reader.json(ArtifactRef((directory / f"{identity}.json").as_posix(), entry["sha256"]))
    return review_ref, review, scope_ref, scope


def _manifest(reader: BoundedInputReader, reference: ArtifactRef, run_id: str, snapshot: str
              ) -> dict[str, Any]:
    cache_key = (reference.path, reference.sha256, run_id, snapshot)
    cached = reader._verified_manifests.get(cache_key)
    if cached is not None:
        reader.check_deadline()
        return cached
    pending = [reference]
    seen: set[ArtifactRef] = set()
    visited: dict[tuple[str, str, str, str], dict[str, Any]] = {}
    root_document: dict[str, Any] | None = None
    while pending:
        current = pending.pop()
        if current in seen:
            continue
        seen.add(current)
        sub_key = (current.path, current.sha256, run_id, snapshot)
        cached_sub = reader._verified_manifests.get(sub_key)
        if cached_sub is not None:
            if current == reference:
                root_document = cached_sub
            continue
        document = reader.json(current)
        _require(document.get("schema") == MANIFEST_SCHEMA and document.get("run_id") == run_id
                 and document.get("target_snapshot") == snapshot,
                 "accepted manifest scope identity disagrees", Reason.IDENTITY_CONFLICT)
        visited[sub_key] = document
        if current == reference:
            root_document = document
        for raw in document["indexes"]:
            reader.verify(ArtifactRef(raw["relative_path"], raw["sha256"]))
        pending.extend(_ref(raw) for raw in document.get("upstream_manifests", ()))
    reader.check_deadline()
    verified, digest = load_verified_manifest(reader.root, reader.path(reference.path), reference.sha256)
    reader.check_deadline()
    _require(digest == reference.sha256 and canonical_bytes(verified) == canonical_bytes(root_document),
             "accepted manifest changed during verification", Reason.INPUT_TAMPERED)
    assert root_document is not None
    reader._verified_manifests.update(visited)
    reader._verified_manifests[cache_key] = root_document
    return root_document


def _scope(reader: BoundedInputReader, scope: Mapping[str, Any], review: Mapping[str, Any]
           ) -> tuple[ArtifactRef, dict[str, Any]]:
    _require(scope.get("schema") == _SCOPE_SCHEMA and scope.get("run_id") == reader.root.name,
             "accepted scope schema/run identity disagrees", Reason.IDENTITY_CONFLICT)
    require_sha256(scope["target_snapshot"])
    reference = ArtifactRef(scope["manifest_path"], scope["manifest_sha256"])
    _require(reference.sha256 == review["accepted_manifest_sha256"],
             "accepted scope manifest differs from review", Reason.IDENTITY_CONFLICT)
    manifest = _manifest(reader, reference, reader.root.name, scope["target_snapshot"])
    actual = [(raw["name"], raw.get("shard_id", "default"), raw["sha256"]) for raw in manifest["indexes"]]
    declared = [(raw["name"], raw["shard_id"], raw["sha256"]) for raw in scope["shards"]]
    _require(len(set(actual)) == len(actual) and len(set(declared)) == len(declared)
             and set(actual) == set(declared), "accepted scope shard sets disagree", Reason.IDENTITY_CONFLICT)
    return reference, manifest


def _source(reader: BoundedInputReader, settings: OpenVexExportSettings, snapshot: str,
            config_ref: ArtifactRef, resolved: Mapping[str, Any], manifest: Mapping[str, Any]) -> SourceIdentity:
    automatic = not settings.repository_iri
    repository_iri = settings.repository_iri or snapshot_repository_iri(snapshot)
    qualifications = [
        "Identity is the accepted reviewed source snapshot and frozen configuration, not a released artifact.",
        "Configuration SHA-256: " + config_ref.sha256,
    ]
    profile = resolved.get("configuration_profile")
    if isinstance(profile, Mapping):
        qualifications.append("Observed configuration profile SHA-256: " + json_sha256(profile))
    if any(raw["name"] == "build" for raw in manifest["indexes"]):
        qualifications.append("Accepted metadata includes build index shards; this does not assert build success.")
    intake = _accepted(reader, INTAKE_JOB, optional=True)
    acquisition_ref = None
    basis = (RepositoryIdentityBasis.SOURCE_SNAPSHOT if automatic
             else RepositoryIdentityBasis.OPERATOR_DECLARED)
    if automatic:
        qualifications.append(
            "Repository identity is a local namespace derived from the accepted source snapshot; "
            "no repository publisher, release or distribution identity is asserted."
        )
    if intake is not None:
        _require_compatible_configurations(
            reader, intake.handoff.get("resolved_config_sha256"), config_ref.sha256,
            message="accepted intake configuration is stale", reason=Reason.INPUT_STALE,
        )
        intake_ref = _ref(_published(intake.handoff, "publish_intake.publish_handoff")["artifact"])
        document = reader.json(intake_ref)
        fingerprint = document["fingerprint"]
        _require(document.get("schema") == "appsec-review/review-intake/1"
                 and fingerprint.get("sha256") == snapshot,
                 "accepted intake snapshot disagrees", Reason.IDENTITY_CONFLICT)
        record = fingerprint["acquisition"]
        if record is not None:
            acquisition_ref = ArtifactRef(record["manifest"], record["manifest_sha256"])
            acquisition = reader.json(acquisition_ref)
            _require(acquisition.get("schema") in {
                "appsec-review/target-acquisition/1", "appsec-review/target-system-acquisition/1"},
                "unsupported accepted acquisition schema", Reason.SCHEMA_INVALID)
            _require(acquisition["identity_sha256"] == json_sha256(acquisition["identity"])
                     and acquisition["status"] in {"COMPLETE", "PARTIAL"}
                     and all(record[key] == acquisition[key] for key in (
                         "schema", "identity", "identity_sha256", "acquisition_id", "status")),
                     "accepted acquisition identity disagrees", Reason.IDENTITY_CONFLICT)
            matches = require_sha256(acquisition["tree"]["sha256"]) == snapshot
            _require(type(record["tree_matches"]) is bool and record["tree_matches"] == matches,
                     "acquisition snapshot qualification disagrees", Reason.IDENTITY_CONFLICT)
            spec = acquisition["spec"]
            if acquisition["schema"] == "appsec-review/target-acquisition/1":
                identity = acquisition["identity"]
                _require(spec["kind"] in {"git", "perforce", "review_export"}
                         and identity["kind"] == spec["kind"],
                         "acquisition source kinds disagree", Reason.IDENTITY_CONFLICT)
                if spec["kind"] in {"git", "review_export"}:
                    revision_key = "commit" if spec["kind"] == "git" else "revision"
                    _require(spec[revision_key] == identity[revision_key],
                             "acquisition source revisions disagree", Reason.IDENTITY_CONFLICT)
            repository = spec.get("url") if spec.get("kind") == "git" else spec.get("clone_url")
            if repository is not None and not automatic:
                with _errors(reader.phase, Reason.IDENTITY_CONFLICT):
                    validate_repository_iri(repository)
                _require(repository == settings.repository_iri,
                         "operator repository identity conflicts with accepted acquisition", Reason.IDENTITY_CONFLICT)
            elif not automatic:
                qualifications.append("Acquisition establishes no single repository IRI; repository identity is operator asserted.")
            qualifications.extend((
                "Accepted acquisition status: " + acquisition["status"],
                "Acquired tree matches the reviewed snapshot." if matches
                else "Acquired tree differs from the reviewed snapshot; no acquired revision is asserted as the reviewed tree.",
                "Accepted acquisition gaps SHA-256: " + json_sha256(record["gaps"]),
            ))
            if not automatic:
                basis = RepositoryIdentityBasis.ACCEPTED_ACQUISITION
    if acquisition_ref is None and not automatic:
        qualifications.append("No accepted acquisition provenance supplies a repository or commit; repository identity is operator asserted.")
    return SourceIdentity(repository_iri, basis, snapshot, acquisition_ref, tuple(qualifications))


def _findings(reader: BoundedInputReader, gate: Mapping[str, Any], review: Mapping[str, Any],
              review_handoff: Mapping[str, Any]) -> tuple[VerifiedFinding, ...]:
    projection_ref = _ref(gate["inputs"]["projection"])
    ledger_ref = _ref(gate["inputs"]["claim_ledger"])
    projection = reader.json(projection_ref)
    _require(projection.get("schema") == "appsec-review/claim-projection/1"
             and projection.get("ledger_head_sha256") == gate["review"]["ledger_head_sha256"]
             and json_sha256(projection) == gate["review"]["projection_sha256"],
             "claim projection identity disagrees", Reason.IDENTITY_CONFLICT)
    score_root = PurePosixPath(_ref(_published(review_handoff, "scoring.score_claims")["artifact"]).path).parent / "scores"
    scores = {raw["score_id"]: ArtifactRef((score_root / f"{raw['score_id']}.json").as_posix(), raw["sha256"])
              for raw in review["score_packages"]}
    from appsec_review.jobs.job_inference_security_review.independent_club_bridge import (
        load_promoted_club_findings,
    )
    promoted_club = load_promoted_club_findings(reader.root)
    for sid, s_ref in promoted_club.score_records.items():
        scores.setdefault(sid, ArtifactRef(s_ref["path"], s_ref["sha256"]))
    promoted_club_rels = promoted_club.relations_by_claim
    promoted_supported_fids = {
        fid for fid, fdoc in promoted_club.findings.items() if fdoc.get("state") == "supported"
    }
    findings = []
    for row in gate["packages"]:
        reader.check_deadline()
        proj_rels = projection["relations"].get(row["claim_id"]) or ()
        by_id: dict[str, Mapping[str, Any]] = {relation["relation_id"]: relation for relation in proj_rels}
        _require(len(by_id) == len(proj_rels), "duplicate resolving evidence relation", Reason.IDENTITY_CONFLICT)
        club_rels = promoted_club_rels.get(row["claim_id"]) or ()
        if club_rels:
            club_by_id = {relation["relation_id"]: relation for relation in club_rels}
            _require(len(club_by_id) == len(club_rels), "duplicate resolving evidence relation", Reason.IDENTITY_CONFLICT)
            for rid, rel in club_by_id.items():
                by_id.setdefault(rid, rel)
        ids = [*row["direct_evidence"], *row["analyst_assessed_evidence"]]
        _require(len(ids) == len(set(ids)), "duplicate finding evidence id", Reason.IDENTITY_CONFLICT)
        if not (not by_id and row["finding_package_id"] in promoted_supported_fids):
            _require(set(ids) <= set(by_id)
                     and all(by_id[identity]["claim_id"] == row["claim_id"] for identity in ids),
                     "finding evidence does not resolve through the accepted projection", Reason.IDENTITY_CONFLICT)
        refs = tuple(scores[score["score_id"]] for score in row["scores"])
        _require(all(ref.sha256 == score["sha256"] for ref, score in zip(refs, row["scores"])),
                 "finding score identity disagrees", Reason.IDENTITY_CONFLICT)
        for reference, score in zip(refs, row["scores"]):
            package = reader.json(reference)
            _require(package["claim_id"] == row["claim_id"] and package["score_id"] == score["score_id"]
                     and project_score(reference.to_json(), package) == score,
                     "score package claim/projection disagrees", Reason.IDENTITY_CONFLICT)
        findings.append(VerifiedFinding(row, refs, (ledger_ref, projection_ref)))
    return tuple(findings)


def verify_inputs(
    run_root: Path, settings: OpenVexExportSettings, repository_root: Path, *,
    resolved_config_sha256: str | None = None,
) -> VerifiedInputs:
    """Re-prove accepted gate/review/scope/configuration without accessing a target checkout."""
    with _errors(ExportPhase.LOAD), ExitStack() as stack:
        with _errors(ExportPhase.LOAD, Reason.CONFIGURATION_INVALID):
            settings = OpenVexExportSettings.from_mapping(settings.to_mapping())
            settings.require_enabled()
        reader = BoundedInputReader(run_root, settings)
        config_manifest_ref, config_ref, resolved = _configuration(
            reader, settings, expected_sha256=resolved_config_sha256,
        )
        stack.enter_context(validation_scope(reader.root))
        gate_job = _accepted(reader, GATE_JOB)
        review_job = _accepted(reader, REVIEW_JOB)
        assert gate_job is not None and review_job is not None
        upstream_shas = gate_job.handoff.get("upstream_handoff_sha256")
        if not gate_job.path.startswith("jobs/") or (
            isinstance(upstream_shas, Mapping) and REVIEW_JOB in upstream_shas
        ):
            _require(
                isinstance(upstream_shas, Mapping) and upstream_shas.get(REVIEW_JOB) == review_job.sha256,
                "gate was accepted against another review handoff",
                Reason.INPUT_STALE,
            )
        _, gate_config_ref, _ = _require_compatible_configurations(
            reader, gate_job.handoff.get("resolved_config_sha256"), config_ref.sha256,
            message="accepted handoff uses another frozen configuration", reason=Reason.INPUT_STALE,
        )
        _, _, review_resolved = _require_compatible_configurations(
            reader, review_job.handoff.get("resolved_config_sha256"), gate_config_ref.sha256,
            message="accepted handoff uses another frozen configuration", reason=Reason.INPUT_STALE,
        )
        semantic, policy = _review_policy_digests(reader, review_resolved)
        published = _published(gate_job.handoff, "acceptance.publish_handoff")
        _require(published.get("schema") == FINAL_PUBLICATION_GATE_HANDOFF_SCHEMA,
                 "unsupported gate handoff schema", Reason.SCHEMA_INVALID)
        gate_ref = _ref(published["artifact"])
        gate = reader.json(gate_ref)
        _require(gate.get("run_id") == reader.root.name, "gate belongs to another run", Reason.IDENTITY_CONFLICT)
        _require(
            isinstance(gate.get("inputs"), Mapping)
            and isinstance(gate["inputs"].get("job_handoff"), Mapping)
            and gate["inputs"]["job_handoff"].get("sha256") == review_job.sha256,
            "gate was accepted against another review handoff",
            Reason.INPUT_STALE,
        )
        _require(len(gate["packages"]) <= settings.max_packages, "gate package bound exceeded", Reason.BOUND_EXCEEDED)
        _require(len(gate["bindings"]) <= settings.max_bindings, "gate binding bound exceeded", Reason.BOUND_EXCEEDED)
        for raw in gate["bindings"]:
            reader.verify(_ref(raw))
        for name in ("inputs", "capabilities", "attachments"):
            for reference in _references(gate[name]):
                reader.verify(reference)
        review_ref, review, scope_ref, scope = _preflight_review(reader, review_job.handoff)
        with _errors(ExportPhase.LOAD, Reason.SCHEMA_INVALID):
            schemas = SchemaSet(Path(repository_root) / "docs" / "schemas" / "final-report")
            schemas.validate("final-publication-gate", gate)
        reader.check_deadline()
        # The gate classifies the verified review together with its protected decision-audit summary
        # (``classify.decision_audit_summary``); the projection recomputed here must start from the same document, or
        # the gate's audit limitations (``decision_audit_partial``, ``decision_audit_scope``) never reproduce. Run
        # 2026-11-16-0003 failed its last job on exactly that.
        with reader.upstream_verifier():
            authoritative = load_accepted_review(reader.root, SchemaSet(Path(repository_root) / SCHEMA_DIRECTORY),
                                                 max_packages=settings.max_packages, include_decision_audit=True)
        reader.check_deadline()
        certified_bindings = {_ref(raw) for raw in gate["bindings"]}
        _require({_ref(raw) for raw in authoritative.document["bindings"]} | {gate_config_ref} <= certified_bindings,
                 "accepted gate omits authoritative review/configuration bindings", Reason.INPUT_STALE)
        # Completion is a pre-gate certified snapshot, never rediscovered from optional latest heads.
        from appsec_review.jobs.accepted_review import merge_promoted_club_into_verified_review
        merged_authoritative = merge_promoted_club_into_verified_review(
            reader.root,
            authoritative.document,
            max_packages=settings.max_packages,
        )
        document = {**merged_authoritative, "capabilities": gate["capabilities"],
                    "attachments": gate["attachments"], "bindings": gate["bindings"]}
        document["_decision_audit"] = classifier.decision_audit_summary(
            authoritative.decision_audit, document["inputs"]["job_handoff"]["sha256"])
        document["jobs_lost"] = lost_jobs(reader.root)
        # The gate names a missing or stale reference feed, claims without a rating and packages without an answer as
        # limitations, so the projection needs the same gaps.

        def gaps_of(producer: str) -> Iterator[ProducerGap]:
            for _instance, attempt, _status in completed_instances(reader.root, producer):
                yield from iter_instance_gaps(attempt)

        for name, found_in, producer in (
                ("reference_feed_gaps", classifier.reference_feed_gaps, PRECOMPUTED_PRODUCTS.job),
                ("unscored_claim_gaps", classifier.unscored_claim_gaps, SCORES_AND_FINDINGS.job)):
            document[name] = found_in(gaps_of(producer))
        document["unanswered_packages"] = classifier.unanswered_packages(
            {job: gaps_of(job) for job in classifier.ASKED_PACKAGES})
        expected = classifier.gate_document(FINAL_PUBLICATION_GATE_SCHEMA, document, classifier.classify(document))
        _require(canonical_bytes(gate) == canonical_bytes(expected),
                 "accepted gate does not exactly equal its authoritative classifier projection", Reason.INPUT_STALE)
        _require(type(published["item_count"]) is int and published["item_count"] == gate["package_counts"]["total"]
                 == len(gate["packages"]), "published gate item count disagrees")
        with _errors(ExportPhase.LOAD), reader.upstream_verifier():
            certified_job, certified_gate = load_accepted_gate(
                reader.root, schemas, expected_handoff_sha256=gate_job.sha256)
        reader.check_deadline()
        _require((certified_job.path, certified_job.sha256) == (gate_job.path, gate_job.sha256)
                 and canonical_bytes(certified_job.handoff) == canonical_bytes(gate_job.handoff)
                 and canonical_bytes(certified_gate) == canonical_bytes(gate),
                 "accepted gate snapshot changed during verification", Reason.INPUT_STALE)
        _require(gate["review"]["configuration_sha256"] == semantic
                 and gate["review"]["ship_block_policy_sha256"] == policy,
                 "accepted review settings/policy differ from frozen configuration", Reason.IDENTITY_CONFLICT)
        manifest_ref, manifest = _scope(reader, scope, review)
        for accepted in (gate_job, review_job):
            declared_snapshot = accepted.handoff.get("evidence_target_snapshot",
                                                      accepted.handoff.get("source_fingerprint", "none"))
            _require(declared_snapshot in {"none", scope["target_snapshot"]},
                     "accepted job snapshot qualification disagrees", Reason.IDENTITY_CONFLICT)
        source = _source(reader, settings, scope["target_snapshot"], config_ref, resolved, manifest)
        findings = _findings(reader, gate, review, review_job.handoff)
        provenance = ExportProvenance(
            ArtifactRef(gate_job.path, gate_job.sha256), gate_ref,
            ArtifactRef(review_job.path, review_job.sha256), review_ref, scope_ref, manifest_ref,
            config_manifest_ref, config_ref, semantic, gate["review"]["lead_package_manifest_sha256"],
            gate["review"]["package_manifest_sha256"], gate["review"]["ledger_head_sha256"],
            gate["review"]["projection_sha256"], policy,
        )
        from .dependencies import read_dependency_inputs
        read_dependency_inputs(
            reader, repository_root, resolved_config_sha256=config_ref.sha256,
            target_snapshot=source.target_snapshot,
        )
        # Upstream authorities may use validation admissions. Re-read bounded bytes, not their cache.
        reader.reprove()
        reader.check_deadline()
        result = VerifiedInputs(reader.root.name, provenance, source, gate_job.handoff["completed_at"],
                                settings.settings_sha256(), gate, findings, _durable_inventory(reader.inventory))
        reader.check_deadline()
        return result


def reprove_inputs(
    run_root: Path, verified: VerifiedInputs, settings: OpenVexExportSettings,
    repository_root: Path, *, resolved_config_sha256: str | None = None,
) -> None:
    """Re-run acceptance/custody and require the complete original input pin set."""
    with _errors(ExportPhase.ACCEPT):
        try:
            current = verify_inputs(
                run_root, settings, repository_root, resolved_config_sha256=resolved_config_sha256,
            )
        except ExportError as exc:
            raise ExportError("OpenVEX inputs no longer verify at acceptance",
                              reason=exc.reason, phase=ExportPhase.ACCEPT) from exc
        _require(canonical_bytes(current.to_json()) == canonical_bytes(verified.to_json()),
                 "OpenVEX accepted inputs changed after load", Reason.INPUT_STALE, phase=ExportPhase.ACCEPT)


__all__ = ["BoundedInputReader", "reprove_inputs", "verify_inputs"]
