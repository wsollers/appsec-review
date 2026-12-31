"""Immutable gather-point file and shard validation snapshot passed by copy to consumers.

Built once at the gather point (``job_review_data_indexing``, extended with the final
``DOCUMENT_NAVIGATION`` shard at ``job_document_issue_analysis``) after upstream artifacts
and index shards are sealed read-only. Every Python process, worker thread, retrieval core,
and MCP adapter receives its own shallow-copied ``dict`` view over frozen records, avoiding
shared-object lock contention and repeated first-principles SHA-256 / SQLite re-validation.
"""
from __future__ import annotations

from collections.abc import Iterable, Iterator, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import dataclass
import hashlib
import json
from json.decoder import WHITESPACE
import mmap
import os
from pathlib import Path, PurePosixPath
import re
import sqlite3
import stat
import time
import threading
from typing import TYPE_CHECKING, Any

from .atomic import atomic_bytes, canonical_json, file_sha256, timed_fsync
from .whole_file import read_pieces

if TYPE_CHECKING:
    from appsec_review.indexing.store import AcceptedHandoff

SNAPSHOT_SCHEMA = "appsec-review/validation-snapshot/2"
# Version 1 also held the whole body of every handoff. It is still read, without the bodies.
_READABLE_SCHEMAS = frozenset({"appsec-review/validation-snapshot/1", SNAPSHOT_SCHEMA})
POST_GATHER_JOBS = frozenset({
    "job_review_package_assembly",
    "job_document_issue_analysis",
    "job_independent_review_club",
    "job_inference_security_review",
    "job_source_only_judgment",
    "job_lean_finding_verification",
    "job_lean_claim_intake",
    "job_lean_proposition_freeze",
    "job_lean_statement_check",
    "job_lean_fact_proof",
    "job_lean_determination",
    "job_lean_round_record",
    "job_poc_generation",
    "job_remediation_planning",
    "job_remediation_validation",
    "job_dossier_publication",
    "job_final_publication_gate",
    "job_final_report_publication",
    "job_detailed_finding_report",
    "job_openvex_export",
    "job_results_repository_push",
})
_PRE_DOC_NAV_JOBS = frozenset({
    "job_review_package_assembly",
    "job_document_issue_analysis",
})
_HASH_RE = re.compile(r"^[0-9a-f]{64}$")
_ATTEMPT_RE = re.compile(r"^attempt_[0-9]{4,}$")

# Bounded per-process prototype cache keyed by (resolved_snapshot_path, snapshot_sha256, stat_stamp).
# Callers never receive the cached instance directly; they always receive ``prototype.copy()``.
_PROTOTYPE_LOCK = threading.Lock()
_PROTOTYPES: dict[tuple[str, str, tuple[int, int, int, int, int, int]], "ValidationSnapshot"] = {}
_MAX_PROTOTYPES = 8


def _stat_tuple(st: os.stat_result) -> tuple[int, int, int, int, int, int]:
    return (
        st.st_dev,
        st.st_ino,
        st.st_size,
        st.st_mtime_ns,
        st.st_ctime_ns,
        stat.S_IMODE(st.st_mode),
    )


def _seal_regular_file(path: Path) -> os.stat_result:
    st = path.lstat()
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise ValueError(f"cannot seal non-regular file: {path}")
    readonly_mode = (stat.S_IMODE(st.st_mode) & ~0o222) | 0o444
    try:
        fd = os.open(path, os.O_RDONLY)
        try:
            timed_fsync(fd)
        finally:
            os.close(fd)
    except OSError:
        pass
    if stat.S_IMODE(st.st_mode) != readonly_mode:
        try:
            os.chmod(path, readonly_mode)
        except OSError:
            pass
        st = path.lstat()
    return st


def seal_output_tree_files(root: Path) -> None:
    """Fsync and seal regular files ``0o444`` before recording their final stat stamps."""
    target = Path(root)
    if not target.exists():
        return
    for dirpath_str, _dirnames, filenames in os.walk(target, topdown=True, followlinks=False):
        dirpath = Path(dirpath_str)
        for filename in filenames:
            if filename.startswith((".tmp-", ".publish-")) or filename.endswith(".lock"):
                continue
            fpath = dirpath / filename
            try:
                st = fpath.lstat()
            except FileNotFoundError:
                continue
            if not stat.S_ISLNK(st.st_mode) and stat.S_ISREG(st.st_mode):
                _seal_regular_file(fpath)


def _normalize_rel_posix(raw: str) -> str | None:
    if not isinstance(raw, str) or not raw or "\\" in raw or ":" in raw:
        return None
    pure = PurePosixPath(raw)
    if pure.is_absolute() or not pure.parts or any(part in {"", ".", ".."} for part in pure.parts):
        return None
    normalized = "/".join(pure.parts)
    return normalized if normalized == raw else None


_REHASHED_STAMPS: dict[tuple[str, str], tuple[int, ...]] = {}
# File times move in coarse ticks: a change in the tick of the last one leaves the stamp the same. A
# stamp counts only when the file was last touched this long before it was read.
_SETTLED_NS = 2_000_000_000


def _full_stamp(st: os.stat_result) -> tuple[int, ...]:
    return (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns, st.st_mode)


@dataclass(frozen=True, slots=True)
class FileValidationRecord:
    """Immutable provenance record for one file at the gather point."""

    path: str
    domain: str
    resolved_rel_path: str
    sha256: str
    size_bytes: int
    mtime_ns: int
    ctime_ns: int
    dev: int
    ino: int
    mode: int

    def matches_stat(self, st: os.stat_result) -> bool:
        return (
            stat.S_ISREG(st.st_mode)
            and st.st_dev == self.dev
            and st.st_ino == self.ino
            and st.st_size == self.size_bytes
            and st.st_mtime_ns == self.mtime_ns
            and st.st_ctime_ns == self.ctime_ns
            and stat.S_IMODE(st.st_mode) == self.mode
        )

    @property
    def file_stamp(self) -> tuple[int, int, int, int, int]:
        return (self.dev, self.ino, self.size_bytes, self.mtime_ns, self.ctime_ns)

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "domain": self.domain,
            "resolved_rel_path": self.resolved_rel_path,
            "sha256": self.sha256,
            "size_bytes": self.size_bytes,
            "mtime_ns": self.mtime_ns,
            "ctime_ns": self.ctime_ns,
            "dev": self.dev,
            "ino": self.ino,
            "mode": self.mode,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "FileValidationRecord":
        return cls(
            path=str(data["path"]),
            domain=str(data["domain"]),
            resolved_rel_path=str(data["resolved_rel_path"]),
            sha256=str(data["sha256"]),
            size_bytes=int(data["size_bytes"]),
            mtime_ns=int(data["mtime_ns"]),
            ctime_ns=int(data["ctime_ns"]),
            dev=int(data["dev"]),
            ino=int(data["ino"]),
            mode=int(data["mode"]),
        )


@dataclass(frozen=True, slots=True)
class PrevalidatedShardRecord:
    """Immutable pre-verified SQLite shard summary captured at the gather point."""

    relative_path: str
    sha256: str
    name: str
    shard_id: str
    schema: str
    fingerprint: str
    target_snapshot: str
    metadata: tuple[tuple[str, str], ...]
    coverage: tuple[tuple[str, str, str | None], ...]
    kind_counts: tuple[tuple[str, int], ...]
    projection_counts: tuple[tuple[str, int], ...]
    entity_count: int
    relation_count: int
    counts_agree: bool
    custody_rows: tuple[tuple[str, str, bytes], ...]
    swift_clean: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "relative_path": self.relative_path,
            "sha256": self.sha256,
            "name": self.name,
            "shard_id": self.shard_id,
            "schema": self.schema,
            "fingerprint": self.fingerprint,
            "target_snapshot": self.target_snapshot,
            "metadata": [[k, v] for k, v in self.metadata],
            "coverage": [[a, s, g] for a, s, g in self.coverage],
            "kind_counts": [[k, n] for k, n in self.kind_counts],
            "projection_counts": [[k, n] for k, n in self.projection_counts],
            "entity_count": self.entity_count,
            "relation_count": self.relation_count,
            "counts_agree": self.counts_agree,
            "custody_rows": [
                [p, s, raw.decode("utf-8")] for p, s, raw in self.custody_rows
            ],
            "swift_clean": self.swift_clean,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "PrevalidatedShardRecord":
        return cls(
            relative_path=str(data["relative_path"]),
            sha256=str(data["sha256"]),
            name=str(data["name"]),
            shard_id=str(data["shard_id"]),
            schema=str(data["schema"]),
            fingerprint=str(data["fingerprint"]),
            target_snapshot=str(data["target_snapshot"]),
            metadata=tuple((str(k), str(v)) for k, v in data.get("metadata", ())),
            coverage=tuple(
                (str(a), str(s), None if g is None else str(g))
                for a, s, g in data.get("coverage", ())
            ),
            kind_counts=tuple((str(k), int(n)) for k, n in data.get("kind_counts", ())),
            projection_counts=tuple(
                (str(k), int(n)) for k, n in data.get("projection_counts", ())
            ),
            entity_count=int(data["entity_count"]),
            relation_count=int(data["relation_count"]),
            counts_agree=bool(data["counts_agree"]),
            custody_rows=tuple(
                (str(p), str(s), str(raw).encode("utf-8"))
                for p, s, raw in data.get("custody_rows", ())
            ),
            swift_clean=bool(data.get("swift_clean", True)),
        )


@dataclass(frozen=True, slots=True)
class PrevalidatedManifestRecord:
    """Immutable pre-verified retrieval manifest record with relation-closure proof."""

    relative_path: str
    sha256: str
    content_sha256: str
    run_id: str
    target_snapshot: str
    target_root: str
    document_json: bytes
    upstream_manifests: tuple[tuple[str, str], ...]
    shard_refs: tuple[tuple[str, str], ...]
    relation_closure_verified: bool

    def document_copy(self) -> dict[str, Any]:
        return json.loads(self.document_json.decode("utf-8"))

    def to_dict(self) -> dict[str, Any]:
        return {
            "relative_path": self.relative_path,
            "sha256": self.sha256,
            "content_sha256": self.content_sha256,
            "run_id": self.run_id,
            "target_snapshot": self.target_snapshot,
            "target_root": self.target_root,
            "document": json.loads(self.document_json.decode("utf-8")),
            "upstream_manifests": [[p, s] for p, s in self.upstream_manifests],
            "shard_refs": [[p, s] for p, s in self.shard_refs],
            "relation_closure_verified": self.relation_closure_verified,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "PrevalidatedManifestRecord":
        doc_bytes = canonical_json(data["document"])
        return cls(
            relative_path=str(data["relative_path"]),
            sha256=str(data["sha256"]),
            content_sha256=str(data["content_sha256"]),
            run_id=str(data["run_id"]),
            target_snapshot=str(data["target_snapshot"]),
            target_root=str(data["target_root"]),
            document_json=doc_bytes,
            upstream_manifests=tuple(
                (str(p), str(s)) for p, s in data.get("upstream_manifests", ())
            ),
            shard_refs=tuple((str(p), str(s)) for p, s in data.get("shard_refs", ())),
            relation_closure_verified=bool(data.get("relation_closure_verified", False)),
        )


@dataclass(frozen=True, slots=True)
class PrevalidatedHandoffRecord:
    """Identity of one job handoff at the gather point; its body is built from ``bound_files`` on demand."""

    job_id: str
    sha256: str
    path: str
    instance_attempts: tuple[tuple[str, str], ...]
    bound_files: tuple[tuple[str, str], ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "job_id": self.job_id,
            "sha256": self.sha256,
            "path": self.path,
            "instance_attempts": [[i, a] for i, a in self.instance_attempts],
            "bound_files": [[p, s] for p, s in self.bound_files],
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "PrevalidatedHandoffRecord":
        return cls(
            job_id=str(data["job_id"]),
            sha256=str(data["sha256"]),
            path=str(data["path"]),
            instance_attempts=tuple(
                (str(i), str(a)) for i, a in data.get("instance_attempts", ())
            ),
            bound_files=tuple((str(p), str(s)) for p, s in data.get("bound_files", ())),
        )


class ValidationSnapshot:
    """Per-file provenance validation dictionary passed by copy to downstream processes/threads.

    Each consumer owns its own ``dict`` copies (``files``, ``target_files``, ``shards``,
    ``manifests``, ``handoffs``) referencing frozen immutable records, so concurrent lookups
    need no locks and never contend on shared Python objects.
    """

    __slots__ = (
        "run_id",
        "run_root",
        "target_root",
        "target_snapshot",
        "resolved_config_sha256",
        "swift_enabled",
        "gather_job_id",
        "snapshot_sha256",
        "files",
        "target_files",
        "shards",
        "manifests",
        "handoffs",
        "_run_root_abs",
        "_run_root_real",
        "_run_root_prefix",
        "_target_root_abs",
        "_target_root_real",
        "_target_root_prefix",
    )

    def __init__(
        self,
        *,
        run_id: str,
        run_root: Path,
        target_root: Path | None,
        target_snapshot: str,
        resolved_config_sha256: str,
        swift_enabled: bool,
        gather_job_id: str,
        snapshot_sha256: str,
        files: dict[str, FileValidationRecord],
        target_files: dict[str, FileValidationRecord],
        shards: dict[tuple[str, str], PrevalidatedShardRecord],
        manifests: dict[tuple[str, str], PrevalidatedManifestRecord],
        handoffs: dict[str, PrevalidatedHandoffRecord],
    ) -> None:
        self.run_id = run_id
        self.run_root = Path(run_root).resolve()
        self.target_root = Path(target_root).resolve() if target_root is not None else None
        self.target_snapshot = target_snapshot
        self.resolved_config_sha256 = resolved_config_sha256
        self.swift_enabled = swift_enabled
        self.gather_job_id = gather_job_id
        self.snapshot_sha256 = snapshot_sha256
        self.files = dict(files)
        self.target_files = dict(target_files)
        self.shards = dict(shards)
        self.manifests = dict(manifests)
        self.handoffs = dict(handoffs)
        self._run_root_abs = str(Path(run_root).absolute())
        self._run_root_real = os.path.realpath(self.run_root)
        self._run_root_prefix = os.path.join(self._run_root_real, "")
        if self.target_root is not None:
            self._target_root_abs = str(self.target_root.absolute())
            self._target_root_real = os.path.realpath(self.target_root)
            self._target_root_prefix = os.path.join(self._target_root_real, "")
        else:
            self._target_root_abs = None
            self._target_root_real = None
            self._target_root_prefix = None

    def copy(self) -> "ValidationSnapshot":
        """Return an independent copy with fresh ``dict`` containers over frozen records."""
        clone = ValidationSnapshot.__new__(ValidationSnapshot)
        clone.run_id = self.run_id
        clone.run_root = self.run_root
        clone.target_root = self.target_root
        clone.target_snapshot = self.target_snapshot
        clone.resolved_config_sha256 = self.resolved_config_sha256
        clone.swift_enabled = self.swift_enabled
        clone.gather_job_id = self.gather_job_id
        clone.snapshot_sha256 = self.snapshot_sha256
        clone.files = dict(self.files)
        clone.target_files = dict(self.target_files)
        clone.shards = dict(self.shards)
        clone.manifests = dict(self.manifests)
        clone.handoffs = dict(self.handoffs)
        clone._run_root_abs = self._run_root_abs
        clone._run_root_real = self._run_root_real
        clone._run_root_prefix = self._run_root_prefix
        clone._target_root_abs = self._target_root_abs
        clone._target_root_real = self._target_root_real
        clone._target_root_prefix = self._target_root_prefix
        return clone

    def run_relative(self, path: Path | str) -> str | None:
        if isinstance(path, str):
            norm = _normalize_rel_posix(path)
            if norm is not None:
                return norm
            candidate = Path(path)
        else:
            candidate = path
        if not candidate.is_absolute():
            return _normalize_rel_posix(candidate.as_posix())
        try:
            rel = candidate.absolute().relative_to(self.run_root).as_posix()
            norm = _normalize_rel_posix(rel)
            if norm is not None:
                return norm
        except ValueError:
            pass
        try:
            real = Path(os.path.realpath(candidate))
            rel = real.relative_to(Path(self._run_root_real)).as_posix()
            return _normalize_rel_posix(rel)
        except ValueError:
            return None

    def target_relative(self, path: Path | str) -> str | None:
        if self.target_root is None or self._target_root_real is None:
            return None
        if isinstance(path, str):
            norm = _normalize_rel_posix(path)
            if norm is not None:
                return norm
            candidate = Path(path)
        else:
            candidate = path
        if not candidate.is_absolute():
            return _normalize_rel_posix(candidate.as_posix())
        try:
            rel = candidate.absolute().relative_to(self.target_root).as_posix()
            norm = _normalize_rel_posix(rel)
            if norm is not None:
                return norm
        except ValueError:
            pass
        try:
            real = Path(os.path.realpath(candidate))
            rel = real.relative_to(Path(self._target_root_real)).as_posix()
            return _normalize_rel_posix(rel)
        except ValueError:
            return None

    def _verify_record_on_disk(
        self,
        rec: FileValidationRecord,
        domain_root: Path,
        domain_root_real: str,
        domain_root_prefix: str,
        *,
        expected_sha256: str | None = None,
        expected_size: int | None = None,
    ) -> tuple[Path, FileValidationRecord]:
        if expected_sha256 is not None and rec.sha256 != expected_sha256:
            raise ValueError(f"artifact integrity mismatch: {rec.path}")
        if expected_size is not None and rec.size_bytes != expected_size:
            raise ValueError(f"artifact size mismatch: {rec.path}")
        if domain_root.is_symlink():
            raise ValueError("validation root is a symbolic link")

        if rec.path != rec.resolved_rel_path:
            # Verify canonical jobs/<job_id>/<instance>/current -> attempt_<NNNN> symlink.
            req_parts = PurePosixPath(rec.path).parts
            res_parts = PurePosixPath(rec.resolved_rel_path).parts
            if (
                len(req_parts) < 4
                or len(res_parts) != len(req_parts)
                or req_parts[0] != "jobs"
                or req_parts[3] != "current"
                or req_parts[:3] != res_parts[:3]
                or req_parts[4:] != res_parts[4:]
            ):
                raise ValueError(f"non-canonical symlink alias in snapshot: {rec.path}")
            link_path = domain_root.joinpath(*req_parts[:4])
            try:
                target = os.readlink(link_path)
            except OSError as exc:
                raise FileNotFoundError(f"accepted current symlink missing: {rec.path}") from exc
            if target != res_parts[3] or not _ATTEMPT_RE.fullmatch(target):
                raise ValueError(f"accepted current symlink changed: {rec.path}")
            returned_path = domain_root.joinpath(*req_parts)
        else:
            returned_path = domain_root.joinpath(*PurePosixPath(rec.path).parts)

        concrete = Path(domain_root_real).joinpath(*PurePosixPath(rec.resolved_rel_path).parts)
        try:
            st = concrete.lstat()
        except FileNotFoundError:
            raise
        except OSError as exc:
            raise FileNotFoundError(f"accepted file unavailable: {rec.path}") from exc

        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            raise ValueError(f"accepted file is not a regular file: {rec.path}")

        real_concrete = os.path.realpath(concrete)
        expected_real = os.path.normpath(str(concrete))
        if (
            real_concrete != expected_real
            or real_concrete == domain_root_real
            or not real_concrete.startswith(domain_root_prefix)
        ):
            raise ValueError(f"accepted file path contains a symlink or escapes root: {rec.path}")

        if rec.matches_stat(st):
            return returned_path, rec

        # Stamp differed (e.g. cross-mount st_dev difference or post-gather tampering):
        # verify exact size and full SHA-256 fail-closed. One full read is enough while this process
        # keeps seeing the same new stamp; a shard can be tens of GB and is verified on many lookups.
        proof = (str(concrete), rec.sha256)
        if _REHASHED_STAMPS.get(proof) == _full_stamp(st):
            return returned_path, rec
        if st.st_size != rec.size_bytes:
            raise ValueError(f"accepted file size changed: {rec.path}")
        settled = time.time_ns() - max(st.st_mtime_ns, st.st_ctime_ns) > _SETTLED_NS
        digest = hashlib.sha256()
        read_size = 0
        with concrete.open("rb") as stream:
            for chunk in read_pieces(stream):
                digest.update(chunk)
                read_size += len(chunk)
        if read_size != rec.size_bytes or digest.hexdigest() != rec.sha256:
            raise ValueError(f"accepted file digest changed: {rec.path}")
        if settled and _full_stamp(concrete.lstat()) == _full_stamp(st):
            _REHASHED_STAMPS[proof] = _full_stamp(st)
        return returned_path, rec

    def verify_run_file(
        self,
        path_or_rel: Path | str,
        *,
        expected_sha256: str | None = None,
        expected_size: int | None = None,
    ) -> tuple[Path, FileValidationRecord] | None:
        rel = self.run_relative(path_or_rel)
        if rel is None:
            return None
        rec = self.files.get(rel)
        if rec is None:
            return None
        return self._verify_record_on_disk(
            rec,
            self.run_root,
            self._run_root_real,
            self._run_root_prefix,
            expected_sha256=expected_sha256,
            expected_size=expected_size,
        )

    def verify_target_file(
        self,
        path_or_rel: Path | str,
        *,
        expected_sha256: str | None = None,
        expected_size: int | None = None,
    ) -> tuple[Path, FileValidationRecord] | None:
        if self.target_root is None or self._target_root_real is None or self._target_root_prefix is None:
            return None
        rel = self.target_relative(path_or_rel)
        if rel is None:
            return None
        rec = self.target_files.get(rel)
        if rec is None:
            return None
        return self._verify_record_on_disk(
            rec,
            self.target_root,
            self._target_root_real,
            self._target_root_prefix,
            expected_sha256=expected_sha256,
            expected_size=expected_size,
        )

    def verify_shard(
        self, relative_path: str, expected_sha256: str
    ) -> tuple[Path, PrevalidatedShardRecord, FileValidationRecord] | None:
        norm = _normalize_rel_posix(relative_path)
        if norm is None:
            return None
        pre = self.shards.get((norm, expected_sha256))
        if pre is None:
            return None
        verified = self.verify_run_file(norm, expected_sha256=expected_sha256)
        if verified is None:
            return None
        path, file_rec = verified
        return path, pre, file_rec

    def verify_manifest(
        self, relative_path: str, expected_sha256: str | None
    ) -> tuple[dict[str, Any], str] | None:
        norm = _normalize_rel_posix(relative_path)
        if norm is None:
            return None
        file_rec = self.files.get(norm)
        if file_rec is None:
            return None
        target_sha = expected_sha256 if expected_sha256 is not None else file_rec.sha256
        pre = self.manifests.get((norm, target_sha))
        if pre is None or not pre.relation_closure_verified:
            return None
        if self.verify_run_file(norm, expected_sha256=target_sha) is None:
            return None
        for up_rel, up_sha in pre.upstream_manifests:
            if self.verify_run_file(up_rel, expected_sha256=up_sha) is None:
                return None
        for shard_rel, shard_sha in pre.shard_refs:
            if self.verify_run_file(shard_rel, expected_sha256=shard_sha) is None:
                return None
        # Verify configuration stamps backing swift_enabled when present.
        for cfg_rel in ("data/configuration/manifest.json", "data/configuration/resolved.json"):
            if cfg_rel in self.files:
                self.verify_run_file(cfg_rel)
        return pre.document_copy(), target_sha

    def verify_handoff_sha256(self, job_id: str) -> str | None:
        """The digest of the handoff of ``job_id``, after checking the files it was made from."""
        from appsec_review.runtime.artifacts import completed_instances

        pre = self.handoffs.get(job_id)
        if pre is None:
            return None
        live = completed_instances(self.run_root, job_id)
        live_pairs = tuple((inst, cur.name) for inst, cur, _ in live)
        if live_pairs != pre.instance_attempts:
            return None
        for bpath, bsha in pre.bound_files:
            verified = self.verify_run_file(bpath, expected_sha256=bsha)
            if verified is None:
                return None
        return pre.sha256

    def verify_handoff(self, job_id: str) -> "AcceptedHandoff | None":
        """Build the handoff of ``job_id`` again from its checked files; it must be the recorded one."""
        from appsec_review.indexing.store import _synthetic_handoff_from_instances

        expected = self.verify_handoff_sha256(job_id)
        if expected is None:
            return None
        handoff = _synthetic_handoff_from_instances(self.run_root, job_id)
        if handoff is None or handoff.sha256 != expected:
            raise ValueError(f"accepted handoff digest changed: {job_id}")
        return handoff

    def _header(self) -> dict[str, Any]:
        return {
            "schema": SNAPSHOT_SCHEMA,
            "run_id": self.run_id,
            "target_root": str(self.target_root) if self.target_root is not None else None,
            "target_snapshot": self.target_snapshot,
            "resolved_config_sha256": self.resolved_config_sha256,
            "swift_enabled": self.swift_enabled,
            "gather_job_id": self.gather_job_id,
        }

    def _sections(self) -> dict[str, Mapping[Any, Any]]:
        return {name: getattr(self, name) for name in _RECORD_TYPES}

    def to_document(self) -> dict[str, Any]:
        return self._header() | {
            name: [records[key].to_dict() for key in sorted(records)]
            for name, records in self._sections().items()
        }

    def canonical_bytes(self) -> bytearray:
        """``canonical_json(self.to_document())``, encoded record by record to keep memory low."""
        header, sections = self._header(), self._sections()
        payload = bytearray(b"{")
        for position, name in enumerate(sorted((*header, *sections))):
            payload += b"," if position else b""
            payload += json.dumps(name).encode() + b":"
            if name in header:
                payload += canonical_json(header[name])[:-1]
                continue
            payload += b"["
            for index, key in enumerate(sorted(sections[name])):
                payload += b"," if index else b""
                payload += canonical_json(sections[name][key].to_dict())[:-1]
            payload += b"]"
        payload += b"}\n"
        return payload

    @classmethod
    def from_document(
        cls,
        run_root: Path,
        document: Mapping[str, Any],
        *,
        snapshot_sha256: str,
    ) -> "ValidationSnapshot":
        if not isinstance(document, Mapping) or document.get("schema") not in _READABLE_SCHEMAS:
            raise ValueError("invalid validation snapshot schema")
        resolved_run_root = Path(run_root).resolve()
        if document.get("run_id") != resolved_run_root.name:
            raise ValueError("validation snapshot run isolation mismatch")
        raw_target = document.get("target_root")
        target_root = Path(str(raw_target)).resolve() if isinstance(raw_target, str) and raw_target else None
        records = {
            name: [item if isinstance(item, record_type) else record_type.from_dict(item)
                   for item in document.get(name, ())]
            for name, record_type in _RECORD_TYPES.items()
        }
        return cls(
            run_id=str(document["run_id"]),
            run_root=resolved_run_root,
            target_root=target_root,
            target_snapshot=str(document.get("target_snapshot") or "none"),
            resolved_config_sha256=str(document.get("resolved_config_sha256") or ""),
            swift_enabled=bool(document.get("swift_enabled", False)),
            gather_job_id=str(document.get("gather_job_id") or ""),
            snapshot_sha256=snapshot_sha256,
            files={rec.path: rec for rec in records["files"]},
            target_files={rec.path: rec for rec in records["target_files"]},
            shards={(rec.relative_path, rec.sha256): rec for rec in records["shards"]},
            manifests={(rec.relative_path, rec.sha256): rec for rec in records["manifests"]},
            handoffs={rec.job_id: rec for rec in records["handoffs"]},
        )


_RECORD_TYPES: dict[str, Any] = {
    "files": FileValidationRecord,
    "target_files": FileValidationRecord,
    "shards": PrevalidatedShardRecord,
    "manifests": PrevalidatedManifestRecord,
    "handoffs": PrevalidatedHandoffRecord,
}
_JSON_STRING = rb'"(?:[^"\\]|\\.)*"'
_V1_HANDOFF_END = re.compile(
    rb',"instance_attempts":\[(?:\[' + _JSON_STRING + rb"," + _JSON_STRING + rb'\],?)*\],"job_id":'
    + _JSON_STRING + rb',"path":' + _JSON_STRING + rb',"sha256":"([0-9a-f]{64})"\}'
)


def _without_handoff_bodies(raw: mmap.mmap) -> list[tuple[int, int]]:
    """The parts of a snapshot file to read: all of it but the handoff bodies a version 1 file holds.

    The file is canonical JSON, so a quote inside a string is escaped and a key can be found by its bytes.
    A body ends where the rest of its record follows and the bytes before have the recorded digest. What
    does not look like that stays in, and the parser drops it.
    """
    parts: list[tuple[int, int]] = []
    kept_from = 0
    start = raw.find(b'"handoffs":[')
    record = start + len(b'"handoffs":[')
    while start >= 0 and raw[record:record + 16] == b'{"bound_files":[':
        key = raw.find(b',"handoff":{', record)
        if key < 0 or raw.find(b',"instance_attempts":[', record, key) >= 0:
            break
        body = hashed = key + len(b',"handoff":')
        digest = hashlib.sha256()
        end = raw.find(b',"instance_attempts":[', body)
        while end >= 0:
            for offset in range(hashed, end, 1024 * 1024):
                digest.update(raw[offset:min(offset + 1024 * 1024, end)])
            hashed = end
            tail = _V1_HANDOFF_END.match(raw, end)
            if tail is not None and digest.hexdigest().encode() == tail[1]:
                break
            end = raw.find(b',"instance_attempts":[', end + 1)
        if end < 0:
            break
        parts.append((kept_from, key))
        kept_from = end
        record = tail.end() + 1
    parts.append((kept_from, len(raw)))
    return parts


def _parse_snapshot(text: str) -> dict[str, Any]:
    """Parse a snapshot and turn each record into its frozen form at once, not after the whole document."""
    decode = json.JSONDecoder().raw_decode
    position = 0

    def take(*tokens: str) -> str:
        nonlocal position
        position = WHITESPACE.match(text, position).end()
        token = text[position:position + 1]
        if token not in tokens or not token:
            raise ValueError("invalid validation snapshot document")
        position += 1
        return token

    def value() -> Any:
        nonlocal position
        found, position = decode(text, WHITESPACE.match(text, position).end())
        return found

    def is_next(token: str) -> bool:
        return text.startswith(token, WHITESPACE.match(text, position).end())

    document: dict[str, Any] = {}
    take("{")
    while True:
        name = value()
        take(":")
        record_type = _RECORD_TYPES.get(name)
        if record_type is None:
            document[name] = value()
        else:
            take("[")
            records = document[name] = []
            while not is_next("]"):
                records.append(record_type.from_dict(value()))
                if not is_next("]"):
                    take(",")
            take("]")
        if take(",", "}") == "}":
            break
    if WHITESPACE.match(text, position).end() != len(text):
        raise ValueError("invalid validation snapshot document")
    return document


def _verified_run_file_sha256(run_root: Path, path: Path) -> str:
    """The digest of a run file, read again only when neither this process nor a receipt vouches for it."""
    from .shard_receipts import DIGEST, DIGEST_VALIDATOR, ShardCheck, checked_once
    from .validation import current_validation

    context = current_validation(run_root)
    if context is not None:
        return context._observe_resolved(path)
    return checked_once(
        ShardCheck(run_root, path, DIGEST, DIGEST_VALIDATOR, None), lambda: file_sha256(path),
        describe=lambda digest: (digest, None), restore=lambda digest, _result: digest)


def _record_run_file(
    run_root: Path,
    files: dict[str, FileValidationRecord],
    concrete_file: Path,
    *,
    known_sha256: str | None = None,
    alias_rel_path: str | None = None,
) -> FileValidationRecord | None:
    try:
        st = concrete_file.lstat()
    except OSError:
        return None
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        return None
    resolved_rel = concrete_file.resolve().relative_to(run_root).as_posix()
    norm_resolved = _normalize_rel_posix(resolved_rel)
    if norm_resolved is None:
        return None
    existing = files.get(norm_resolved)
    if existing is not None and existing.matches_stat(st):
        sha = existing.sha256
    else:
        sha = known_sha256 if (known_sha256 and _HASH_RE.fullmatch(known_sha256)) else (
            _verified_run_file_sha256(run_root, concrete_file))
    rec = FileValidationRecord(
        path=norm_resolved,
        domain="run",
        resolved_rel_path=norm_resolved,
        sha256=sha,
        size_bytes=st.st_size,
        mtime_ns=st.st_mtime_ns,
        ctime_ns=st.st_ctime_ns,
        dev=st.st_dev,
        ino=st.st_ino,
        mode=stat.S_IMODE(st.st_mode),
    )
    files[norm_resolved] = rec
    if alias_rel_path is not None:
        norm_alias = _normalize_rel_posix(alias_rel_path)
        if norm_alias is not None and norm_alias != norm_resolved:
            files[norm_alias] = FileValidationRecord(
                path=norm_alias,
                domain="run",
                resolved_rel_path=norm_resolved,
                sha256=sha,
                size_bytes=st.st_size,
                mtime_ns=st.st_mtime_ns,
                ctime_ns=st.st_ctime_ns,
                dev=st.st_dev,
                ino=st.st_ino,
                mode=stat.S_IMODE(st.st_mode),
            )
    return rec


def _attempt_to_current_alias(rel_path: str) -> str | None:
    parts = PurePosixPath(rel_path).parts
    if len(parts) >= 5 and parts[0] == "jobs" and _ATTEMPT_RE.fullmatch(parts[3]):
        return "/".join((*parts[:3], "current", *parts[4:]))
    return None


def _current_to_attempt_rel(run_root: Path, rel_path: str) -> str | None:
    parts = PurePosixPath(rel_path).parts
    if len(parts) >= 5 and parts[0] == "jobs" and parts[3] == "current":
        link = run_root.joinpath(*parts[:4])
        try:
            target = os.readlink(link)
        except OSError:
            return None
        if _ATTEMPT_RE.fullmatch(target):
            return "/".join((*parts[:3], target, *parts[4:]))
    return None


def _extract_shard_record(
    run_root: Path,
    shard: Mapping[str, Any],
    *,
    swift_enabled: bool,
) -> tuple[PrevalidatedShardRecord, str | None]:
    from appsec_review.retrieval._query_work import connect_shard
    from appsec_review.retrieval.custody_rows import selected_custody_rows
    from appsec_review.retrieval.shard_counts import count_rows

    rel_path = str(shard["relative_path"])
    sha256 = str(shard["sha256"])
    candidate = (run_root / rel_path).resolve()
    concrete_rel = candidate.relative_to(run_root).as_posix()
    alias_rel = _attempt_to_current_alias(concrete_rel) if rel_path == concrete_rel else rel_path

    uri = f"{candidate.as_uri()}?mode=ro&immutable=1"
    with closing(connect_shard(uri, timeout=5.0)) as database:
        database.row_factory = sqlite3.Row
        database.execute("PRAGMA query_only=ON")
        metadata_rows = tuple(
            (str(k), str(v))
            for k, v in database.execute("SELECT key, value FROM metadata ORDER BY key")
        )
        meta_dict = dict(metadata_rows)
        coverage_rows = tuple(
            (str(a), str(s), None if g is None else str(g))
            for a, s, g in database.execute(
                "SELECT area, status, gap FROM coverage ORDER BY area, status, gap"
            )
        )
        kind_counts, proj_counts = count_rows(database, shard)
        entity_count = sum(n for _, n in kind_counts)
        relation_count = int(database.execute("SELECT count(*) FROM relations").fetchone()[0])
        declared_entities = sum(json.loads(meta_dict.get("entity_kind_counts", "{}")).values())
        declared_relations = sum(json.loads(meta_dict.get("relation_kind_counts", "{}")).values())
        custody_rows = tuple(dict.fromkeys(selected_custody_rows(database)))

    rec = PrevalidatedShardRecord(
        relative_path=concrete_rel,
        sha256=sha256,
        name=str(shard["name"]),
        shard_id=str(shard.get("shard_id", "default")),
        schema=str(shard["schema"]),
        fingerprint=str(shard["fingerprint"]),
        target_snapshot=str(meta_dict.get("target_snapshot") or ""),
        metadata=metadata_rows,
        coverage=coverage_rows,
        kind_counts=kind_counts,
        projection_counts=proj_counts,
        entity_count=entity_count,
        relation_count=relation_count,
        counts_agree=(entity_count, relation_count) == (declared_entities, declared_relations),
        custody_rows=custody_rows,
        swift_clean=True,
    )
    return rec, alias_rel


def _manifest_upstreams(run_root: Path, document: Mapping[str, Any]) -> Iterator[tuple[str, str, Path]]:
    for up in document.get("upstream_manifests", ()):
        if not isinstance(up, Mapping):
            continue
        up_rel, up_sha = str(up.get("path") or ""), str(up.get("sha256") or "")
        if up_rel and _HASH_RE.fullmatch(up_sha):
            up_path = (run_root / up_rel).resolve()
            if up_path.is_file():
                yield up_rel, up_sha, up_path


def _manifest_shards(
    run_root: Path, document: Mapping[str, Any]
) -> Iterator[tuple[Mapping[str, Any], str, str, Path]]:
    for raw_shard in document.get("indexes", ()):
        if not isinstance(raw_shard, Mapping):
            continue
        s_rel, s_sha = str(raw_shard.get("relative_path") or ""), str(raw_shard.get("sha256") or "")
        if s_rel and _HASH_RE.fullmatch(s_sha):
            s_path = (run_root / s_rel).resolve()
            if s_path.is_file():
                yield raw_shard, s_rel, s_sha, s_path


def _extract_shard_records(
    run_root: Path,
    manifest_path: Path,
    manifest_sha256: str,
    shards: Mapping[tuple[str, str], PrevalidatedShardRecord],
    *,
    swift_enabled: bool,
) -> dict[tuple[str, str], tuple[PrevalidatedShardRecord, str | None]]:
    """Read every shard of the manifest closure that ``shards`` lacks, several at once.

    Shards are visited in the order of ``_collect_manifest_records``: the first manifest that names a shard
    gives its record the name, id and fingerprint.
    """
    from appsec_review.observability.inventory import inventory_active
    from appsec_review.retrieval._query_work import query_active
    from appsec_review.runtime import host_sizing
    from appsec_review.runtime.capacity import CapacityExecutor

    wanted: dict[tuple[str, str], tuple[Mapping[str, Any], int]] = {}
    seen: set[tuple[Path, str]] = set()

    def visit(path: Path, sha256: str) -> None:
        if (path, sha256) in seen:
            return
        seen.add((path, sha256))
        document = json.loads(path.read_text(encoding="utf-8"))
        for _up_rel, up_sha, up_path in _manifest_upstreams(run_root, document):
            visit(up_path, up_sha)
        for raw_shard, _s_rel, s_sha, s_path in _manifest_shards(run_root, document):
            key = (s_path.relative_to(run_root).as_posix(), s_sha)
            if key not in shards and key not in wanted:
                wanted[key] = (raw_shard, s_path.stat().st_size)

    visit(manifest_path.resolve(), manifest_sha256)

    def extract(raw_shard: Mapping[str, Any]) -> tuple[PrevalidatedShardRecord, str | None]:
        return _extract_shard_record(run_root, raw_shard, swift_enabled=swift_enabled)

    # The per-query recorders belong to the calling thread.
    if len(wanted) < 2 or inventory_active() or query_active():
        return {key: extract(raw_shard) for key, (raw_shard, _size) in wanted.items()}
    size = host_sizing.slots("snapshot-shards", host_sizing.SQLITE_THREADS, fixed=4)
    with CapacityExecutor(size, thread_name_prefix="snapshot-shards") as pool:
        # The largest first, so that none of them is left to run alone at the end.
        futures = {key: pool.submit(extract, wanted[key][0])
                   for key in sorted(wanted, key=lambda key: (-wanted[key][1], key))}
        try:
            return {key: futures[key].result() for key in wanted}
        finally:
            for future in futures.values():
                future.cancel()


def _collect_manifest_records(
    run_root: Path,
    manifest_path: Path,
    manifest_sha256: str,
    files: dict[str, FileValidationRecord],
    shards: dict[tuple[str, str], PrevalidatedShardRecord],
    manifests: dict[tuple[str, str], PrevalidatedManifestRecord],
    *,
    swift_enabled: bool,
    current_alias_for_manifest: str | None = None,
    seen: set[tuple[str, str]] | None = None,
    extracted: Mapping[tuple[str, str], tuple[PrevalidatedShardRecord, str | None]] | None = None,
) -> None:
    if seen is None:
        seen = set()
    if extracted is None:
        extracted = _extract_shard_records(
            run_root, manifest_path, manifest_sha256, shards, swift_enabled=swift_enabled)
    resolved = manifest_path.resolve()
    concrete_rel = resolved.relative_to(run_root).as_posix()
    if (concrete_rel, manifest_sha256) in seen:
        return
    seen.add((concrete_rel, manifest_sha256))

    alias_rel = current_alias_for_manifest or _attempt_to_current_alias(concrete_rel)
    _record_run_file(
        run_root,
        files,
        resolved,
        known_sha256=manifest_sha256,
        alias_rel_path=alias_rel,
    )
    doc = json.loads(resolved.read_text(encoding="utf-8"))
    upstream_pairs: list[tuple[str, str]] = []
    all_shard_refs: list[tuple[str, str]] = []

    for up_rel, up_sha, up_path in _manifest_upstreams(run_root, doc):
        up_alias = up_rel if "/current/" in up_rel else _attempt_to_current_alias(up_rel)
        _collect_manifest_records(
            run_root,
            up_path,
            up_sha,
            files,
            shards,
            manifests,
            swift_enabled=swift_enabled,
            current_alias_for_manifest=up_alias,
            seen=seen,
            extracted=extracted,
        )
        upstream_pairs.append((up_rel, up_sha))
        up_concrete_rel = up_path.relative_to(run_root).as_posix()
        up_mrec = manifests.get((up_concrete_rel, up_sha))
        if up_mrec is not None:
            all_shard_refs.extend(up_mrec.shard_refs)

    for _raw_shard, s_rel, s_sha, s_path in _manifest_shards(run_root, doc):
        s_concrete = s_path.relative_to(run_root).as_posix()
        s_alias = s_rel if "/current/" in s_rel else _attempt_to_current_alias(s_concrete)
        _record_run_file(
            run_root,
            files,
            s_path,
            known_sha256=s_sha,
            alias_rel_path=s_alias,
        )
        all_shard_refs.append((s_rel, s_sha))
        if (s_concrete, s_sha) not in shards:
            srec, shard_alias = extracted[(s_concrete, s_sha)]
            shards[(srec.relative_path, s_sha)] = srec
            for alt in {s_rel, shard_alias}:
                if alt and alt != srec.relative_path:
                    shards[(alt, s_sha)] = PrevalidatedShardRecord(
                        relative_path=alt,
                        sha256=srec.sha256,
                        name=srec.name,
                        shard_id=srec.shard_id,
                        schema=srec.schema,
                        fingerprint=srec.fingerprint,
                        target_snapshot=srec.target_snapshot,
                        metadata=srec.metadata,
                        coverage=srec.coverage,
                        kind_counts=srec.kind_counts,
                        projection_counts=srec.projection_counts,
                        entity_count=srec.entity_count,
                        relation_count=srec.relation_count,
                        counts_agree=srec.counts_agree,
                        custody_rows=srec.custody_rows,
                        swift_clean=srec.swift_clean,
                    )
        elif s_rel != s_concrete and (s_rel, s_sha) not in shards:
            base = shards[(s_concrete, s_sha)]
            shards[(s_rel, s_sha)] = PrevalidatedShardRecord(
                relative_path=s_rel,
                sha256=base.sha256,
                name=base.name,
                shard_id=base.shard_id,
                schema=base.schema,
                fingerprint=base.fingerprint,
                target_snapshot=base.target_snapshot,
                metadata=base.metadata,
                coverage=base.coverage,
                kind_counts=base.kind_counts,
                projection_counts=base.projection_counts,
                entity_count=base.entity_count,
                relation_count=base.relation_count,
                counts_agree=base.counts_agree,
                custody_rows=base.custody_rows,
                swift_clean=base.swift_clean,
            )

    dedup_shard_refs = tuple(dict.fromkeys(all_shard_refs))
    doc_bytes = canonical_json(doc)
    for m_key in {concrete_rel, alias_rel}:
        if not m_key:
            continue
        manifests[(m_key, manifest_sha256)] = PrevalidatedManifestRecord(
            relative_path=m_key,
            sha256=manifest_sha256,
            content_sha256=str(doc.get("content_sha256") or ""),
            run_id=str(doc.get("run_id") or run_root.name),
            target_snapshot=str(doc.get("target_snapshot") or ""),
            target_root=str(doc.get("target_root") or ""),
            document_json=doc_bytes,
            upstream_manifests=tuple(upstream_pairs),
            shard_refs=dedup_shard_refs,
            relation_closure_verified=True,
        )


def _index_completed_job_instances(
    run_root: Path,
    job_id: str,
    files: dict[str, FileValidationRecord],
    handoffs: dict[str, PrevalidatedHandoffRecord],
) -> None:
    from appsec_review.indexing.store import _synthetic_handoff_from_instances
    from appsec_review.jobs.artifacts import ARTIFACTS_BY_JOB
    from appsec_review.runtime.artifacts import completed_instances
    from appsec_review.runtime.unit_results import unit_result_of, unit_result_path

    instances = completed_instances(run_root, job_id)
    if not instances:
        return
    dir_artifacts = {
        a.name for a in ARTIFACTS_BY_JOB.get(job_id, ()) if a.kind == "dir"
    }
    bound_files: list[tuple[str, str]] = []
    instance_pairs: list[tuple[str, str]] = []

    for inst, current_dir_raw, _status in instances:
        attempt_dir = Path(current_dir_raw).resolve()
        instance_pairs.append((inst, attempt_dir.name))
        for top_name in ("status.json", "result.json", "claim.json", "gaps.jsonl"):
            top_file = attempt_dir / top_name
            if top_file.is_file() and not top_file.is_symlink():
                alias = f"jobs/{job_id}/{inst}/current/{top_name}"
                rec = _record_run_file(run_root, files, top_file, alias_rel_path=alias)
                if rec is not None and top_name in {"status.json", "result.json"}:
                    bound_files.append((rec.path, rec.sha256))
        out_root = attempt_dir / "out"
        if out_root.is_dir() and not out_root.is_symlink():
            for artifact_dir in sorted(p for p in out_root.iterdir() if p.is_dir() and not p.is_symlink()):
                if artifact_dir.name in dir_artifacts:
                    continue
                for dirpath_str, _dirnames, filenames in os.walk(artifact_dir, topdown=True, followlinks=False):
                    dirpath = Path(dirpath_str)
                    for fname in sorted(filenames):
                        if fname.startswith((".tmp-", ".publish-")) or fname.endswith(".lock"):
                            continue
                        fpath = dirpath / fname
                        rel_in_attempt = fpath.relative_to(attempt_dir).as_posix()
                        alias = f"jobs/{job_id}/{inst}/current/{rel_in_attempt}"
                        rec = _record_run_file(run_root, files, fpath, alias_rel_path=alias)
                        if rec is not None:
                            bound_files.append((rec.path, rec.sha256))

    synthetic = _synthetic_handoff_from_instances(run_root, job_id)
    if synthetic is not None:
        # The handoff was built only after each of these files matched the digest in its reference.
        for output in synthetic.handoff["outputs"].values():
            if (reference := unit_result_of(output)) is not None:
                rec = _record_run_file(run_root, files, unit_result_path(run_root, reference),
                                       known_sha256=str(reference["sha256"]))
                if rec is not None:
                    bound_files.append((rec.path, rec.sha256))
        handoffs[job_id] = PrevalidatedHandoffRecord(
            job_id=job_id,
            sha256=synthetic.sha256,
            path=synthetic.path,
            instance_attempts=tuple(instance_pairs),
            bound_files=tuple(dict.fromkeys(bound_files)),
        )


def _index_run_data_files(run_root: Path, files: dict[str, FileValidationRecord]) -> None:
    run_json = run_root / "run.json"
    if run_json.is_file() and not run_json.is_symlink():
        _record_run_file(run_root, files, run_json)

    immutable_data_subdirs = (
        "data/configuration",
        "data/guidance",
        "data/treesitter/sources",
        "data/binary-evidence/sources",
        "data/indexes/owasp",
        "data/indices",
        "data/indexing/checkpoints",
        "data/shared/objects",
        "data/shared/requests",
        "data/shared/named",
    )
    for rel_dir in immutable_data_subdirs:
        base = run_root / rel_dir
        if not base.is_dir() or base.is_symlink():
            continue
        for dirpath_str, _dirnames, filenames in os.walk(base, topdown=True, followlinks=False):
            dirpath = Path(dirpath_str)
            for fname in sorted(filenames):
                if fname.startswith((".tmp-", ".publish-")) or fname.endswith(".lock"):
                    continue
                # Mutable pointers like accepted.json can move across indexing stages; only seal-stable
                # files or current accepted pointers at gather point are recorded, and verify_run_file
                # checks stat stamps fail-closed if they ever change.
                _record_run_file(run_root, files, dirpath / fname)


def _index_active_attempt_outputs(
    run_root: Path,
    job_id: str,
    attempt_root: Path,
    files: dict[str, FileValidationRecord],
) -> None:
    from appsec_review.jobs.artifacts import ARTIFACTS_BY_JOB

    dir_artifacts = {
        a.name for a in ARTIFACTS_BY_JOB.get(job_id, ()) if a.kind == "dir"
    }
    out_root = attempt_root / "out"
    if not out_root.is_dir() or out_root.is_symlink():
        return
    seal_output_tree_files(out_root)
    for artifact_dir in sorted(p for p in out_root.iterdir() if p.is_dir() and not p.is_symlink()):
        if artifact_dir.name in dir_artifacts or artifact_dir.name == "validation_snapshot":
            continue
        for dirpath_str, _dirnames, filenames in os.walk(artifact_dir, topdown=True, followlinks=False):
            dirpath = Path(dirpath_str)
            for fname in sorted(filenames):
                if fname.startswith((".tmp-", ".publish-")) or fname.endswith(".lock"):
                    continue
                fpath = dirpath / fname
                rel_in_attempt = fpath.relative_to(attempt_root).as_posix()
                alias = f"jobs/{job_id}/default/current/{rel_in_attempt}"
                _record_run_file(run_root, files, fpath, alias_rel_path=alias)


def _index_target_source_files(
    run_root: Path,
    target_root: Path | None,
    manifest_doc: Mapping[str, Any],
    target_files: dict[str, FileValidationRecord],
) -> None:
    if target_root is None or not target_root.is_dir() or target_root.is_symlink():
        return
    target_root_resolved = target_root.resolve()
    target_root_real = os.path.realpath(target_root_resolved)
    target_root_prefix = os.path.join(target_root_real, "")

    source_entries: dict[str, tuple[str, int]] = {}
    for shard in manifest_doc.get("indexes", ()):
        if not isinstance(shard, Mapping) or shard.get("name") != "source":
            continue
        shard_path = (run_root / str(shard.get("relative_path", ""))).resolve()
        if not shard_path.is_file():
            continue
        uri = f"{shard_path.as_uri()}?mode=ro&immutable=1"
        with closing(sqlite3.connect(uri, uri=True, timeout=5.0)) as conn:
            conn.execute("PRAGMA query_only=ON")
            for rel_p, fsha, end_byte in conn.execute(
                "SELECT l.path, l.file_sha256, l.end_byte "
                "FROM entities e JOIN locations l ON l.entity_id = e.identity "
                "WHERE e.kind = 'source_file' ORDER BY l.path"
            ):
                norm = _normalize_rel_posix(str(rel_p))
                if norm is not None and isinstance(fsha, str) and _HASH_RE.fullmatch(fsha):
                    source_entries[norm] = (fsha, int(end_byte))

    if not source_entries:
        return

    def _probe_one(item: tuple[str, tuple[str, int]]) -> FileValidationRecord | None:
        rel_p, (expected_sha, expected_size) = item
        if rel_p in target_files:
            return target_files[rel_p]
        candidate = target_root_resolved.joinpath(*PurePosixPath(rel_p).parts)
        try:
            st = candidate.lstat()
        except OSError:
            return None
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode) or st.st_size != expected_size:
            return None
        real_c = os.path.realpath(candidate)
        if (
            real_c != os.path.normpath(str(candidate))
            or real_c == target_root_real
            or not real_c.startswith(target_root_prefix)
        ):
            return None
        digest = hashlib.sha256()
        total = 0
        try:
            with candidate.open("rb") as stream:
                for chunk in read_pieces(stream):
                    digest.update(chunk)
                    total += len(chunk)
                after = os.fstat(stream.fileno())
        except OSError:
            return None
        if (
            total != expected_size
            or digest.hexdigest() != expected_sha
            or _stat_tuple(after) != _stat_tuple(st)
        ):
            return None
        return FileValidationRecord(
            path=rel_p,
            domain="target",
            resolved_rel_path=rel_p,
            sha256=expected_sha,
            size_bytes=st.st_size,
            mtime_ns=st.st_mtime_ns,
            ctime_ns=st.st_ctime_ns,
            dev=st.st_dev,
            ino=st.st_ino,
            mode=stat.S_IMODE(st.st_mode),
        )

    items = sorted(source_entries.items())
    if len(items) >= 64:
        from appsec_review.runtime import host_sizing

        workers = host_sizing.workers("source-hashing", host_sizing.HASH_THREADS, len(items),
                                      fixed=min(8, os.cpu_count() or 4))
        with (host_sizing.held(workers),
              ThreadPoolExecutor(max_workers=workers, thread_name_prefix="val-snap") as pool):
            results = list(pool.map(_probe_one, items))
    else:
        results = [_probe_one(item) for item in items]

    for rec in results:
        if rec is not None:
            target_files[rec.path] = rec


def _write_sealed_snapshot(destination: Path, snapshot: ValidationSnapshot) -> tuple[ValidationSnapshot, Path, str]:
    payload = snapshot.canonical_bytes()
    sha = hashlib.sha256(payload).hexdigest()
    atomic_bytes(destination, payload)
    del payload
    st = _seal_regular_file(destination)
    finalized = snapshot.copy()
    finalized.snapshot_sha256 = sha
    with _PROTOTYPE_LOCK:
        if len(_PROTOTYPES) >= _MAX_PROTOTYPES:
            _PROTOTYPES.pop(next(iter(_PROTOTYPES)))
        _PROTOTYPES[(os.path.realpath(destination), sha, _stat_tuple(st))] = finalized
    return finalized.copy(), destination, sha


def build_validation_snapshot(
    *,
    run_root: Path,
    attempt_root: Path,
    gather_job_id: str,
    manifest_path: Path,
    manifest_sha256: str,
    upstream_job_ids: Iterable[str],
    destination: Path,
    resolved_config_sha256: str = "",
) -> tuple[ValidationSnapshot, Path, str]:
    """Build and seal the immutable validation snapshot at ``job_review_data_indexing``."""
    from appsec_review.swift_policy import swift_enabled_from_run

    resolved_run_root = Path(run_root).resolve()
    swift_enabled = swift_enabled_from_run(resolved_run_root)
    files: dict[str, FileValidationRecord] = {}
    target_files: dict[str, FileValidationRecord] = {}
    shards: dict[tuple[str, str], PrevalidatedShardRecord] = {}
    manifests: dict[tuple[str, str], PrevalidatedManifestRecord] = {}
    handoffs: dict[str, PrevalidatedHandoffRecord] = {}

    _index_run_data_files(resolved_run_root, files)
    for job_id in sorted(set(upstream_job_ids)):
        if job_id != gather_job_id:
            _index_completed_job_instances(resolved_run_root, job_id, files, handoffs)

    _index_active_attempt_outputs(resolved_run_root, gather_job_id, Path(attempt_root).resolve(), files)
    manifest_alias = f"jobs/{gather_job_id}/default/current/out/index_manifest/{manifest_path.name}"
    _collect_manifest_records(
        resolved_run_root,
        manifest_path,
        manifest_sha256,
        files,
        shards,
        manifests,
        swift_enabled=swift_enabled,
        current_alias_for_manifest=manifest_alias,
    )

    manifest_doc = json.loads(manifest_path.read_text(encoding="utf-8"))
    raw_target = manifest_doc.get("target_root")
    target_root = Path(str(raw_target)).resolve() if isinstance(raw_target, str) and raw_target else None
    if target_root == resolved_run_root:
        target_root = None
    _index_target_source_files(resolved_run_root, target_root, manifest_doc, target_files)

    if not resolved_config_sha256:
        cfg_manifest = resolved_run_root / "data" / "configuration" / "manifest.json"
        if cfg_manifest.is_file():
            try:
                resolved_config_sha256 = str(
                    json.loads(cfg_manifest.read_text(encoding="utf-8")).get("resolved_sha256") or ""
                )
            except (OSError, ValueError):
                resolved_config_sha256 = ""

    snapshot = ValidationSnapshot(
        run_id=resolved_run_root.name,
        run_root=resolved_run_root,
        target_root=target_root,
        target_snapshot=str(manifest_doc.get("target_snapshot") or "none"),
        resolved_config_sha256=resolved_config_sha256,
        swift_enabled=swift_enabled,
        gather_job_id=gather_job_id,
        snapshot_sha256="",
        files=files,
        target_files=target_files,
        shards=shards,
        manifests=manifests,
        handoffs=handoffs,
    )
    return _write_sealed_snapshot(destination, snapshot)


def extend_validation_snapshot(
    *,
    run_root: Path,
    attempt_root: Path,
    gather_job_id: str,
    manifest_path: Path,
    manifest_sha256: str,
    newly_completed_jobs: Iterable[str],
    destination: Path,
    resolved_config_sha256: str = "",
) -> tuple[ValidationSnapshot, Path, str]:
    """Extend a copy of the base gather-point snapshot with final pre-review indexing outputs."""
    from appsec_review.swift_policy import swift_enabled_from_run

    resolved_run_root = Path(run_root).resolve()
    prior = resolve_run_validation_snapshot_copy(
        resolved_run_root, include_document_navigation=False
    )
    if prior is None:
        return build_validation_snapshot(
            run_root=resolved_run_root,
            attempt_root=attempt_root,
            gather_job_id=gather_job_id,
            manifest_path=manifest_path,
            manifest_sha256=manifest_sha256,
            upstream_job_ids=newly_completed_jobs,
            destination=destination,
            resolved_config_sha256=resolved_config_sha256,
        )

    base = prior[0]  # Already an independent .copy()
    swift_enabled = swift_enabled_from_run(resolved_run_root)
    files = base.files
    target_files = base.target_files
    shards = base.shards
    manifests = base.manifests
    handoffs = base.handoffs

    _index_run_data_files(resolved_run_root, files)
    for job_id in sorted(set(newly_completed_jobs)):
        if job_id != gather_job_id:
            _index_completed_job_instances(resolved_run_root, job_id, files, handoffs)

    _index_active_attempt_outputs(resolved_run_root, gather_job_id, Path(attempt_root).resolve(), files)
    manifest_alias = f"jobs/{gather_job_id}/default/current/out/document_navigation/{manifest_path.name}"
    _collect_manifest_records(
        resolved_run_root,
        manifest_path,
        manifest_sha256,
        files,
        shards,
        manifests,
        swift_enabled=swift_enabled,
        current_alias_for_manifest=manifest_alias,
    )

    extended = ValidationSnapshot(
        run_id=base.run_id,
        run_root=resolved_run_root,
        target_root=base.target_root,
        target_snapshot=base.target_snapshot,
        resolved_config_sha256=resolved_config_sha256 or base.resolved_config_sha256,
        swift_enabled=swift_enabled,
        gather_job_id=gather_job_id,
        snapshot_sha256="",
        files=files,
        target_files=target_files,
        shards=shards,
        manifests=manifests,
        handoffs=handoffs,
    )
    return _write_sealed_snapshot(destination, extended)


def load_validation_snapshot_copy(
    run_root: Path,
    snapshot_path: Path,
    expected_sha256: str | None = None,
) -> ValidationSnapshot:
    """Authenticate ``snapshot_path`` and return an independent ``ValidationSnapshot.copy()``."""
    resolved_run_root = Path(run_root).resolve()
    run_root_real = os.path.realpath(resolved_run_root)
    run_root_prefix = os.path.join(run_root_real, "")

    candidate = Path(snapshot_path)
    if not candidate.is_absolute():
        candidate = resolved_run_root / candidate

    # Allow only canonical jobs/<job_id>/<instance>/current symlink if present.
    try:
        rel = candidate.absolute().relative_to(resolved_run_root).as_posix()
        parts = PurePosixPath(rel).parts
        cur = resolved_run_root
        for idx, part in enumerate(parts):
            cur = cur / part
            if cur.is_symlink():
                if not (
                    idx == 3
                    and len(parts) >= 5
                    and parts[0] == "jobs"
                    and part == "current"
                    and _ATTEMPT_RE.fullmatch(os.readlink(cur))
                ):
                    raise ValueError("validation snapshot traverses a non-canonical symlink")
    except ValueError as exc:
        if "non-canonical symlink" in str(exc):
            raise
    except OSError as exc:
        raise FileNotFoundError("validation snapshot unavailable") from exc

    real_path = os.path.realpath(candidate)
    if real_path == run_root_real or not real_path.startswith(run_root_prefix):
        raise ValueError("validation snapshot escapes run root")
    concrete = Path(real_path)
    st = concrete.lstat()
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise ValueError("validation snapshot is not a regular file")
    stamp = _stat_tuple(st)

    if expected_sha256 is not None:
        if not _HASH_RE.fullmatch(expected_sha256):
            raise ValueError("validation snapshot pin must be a lowercase SHA-256")
        with _PROTOTYPE_LOCK:
            cached = _PROTOTYPES.get((real_path, expected_sha256, stamp))
        if cached is not None:
            return cached.copy()

    if not st.st_size:
        raise ValueError("validation snapshot is empty")
    digest = hashlib.sha256()
    with concrete.open("rb") as stream:
        opened = _full_stamp(os.fstat(stream.fileno()))
        for chunk in read_pieces(stream):
            digest.update(chunk)
        actual_sha = digest.hexdigest()
        if expected_sha256 is not None and actual_sha != expected_sha256:
            raise ValueError("validation snapshot digest mismatch")
        with mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ) as raw:
            content = b"".join(raw[start:end] for start, end in _without_handoff_bodies(raw))
        if _full_stamp(os.fstat(stream.fileno())) != opened:
            raise ValueError("validation snapshot changed while it was read")

    with _PROTOTYPE_LOCK:
        cached = _PROTOTYPES.get((real_path, actual_sha, stamp))
        if cached is not None:
            return cached.copy()

    text = content.decode("utf-8")
    del content
    prototype = ValidationSnapshot.from_document(
        resolved_run_root, _parse_snapshot(text), snapshot_sha256=actual_sha
    )
    with _PROTOTYPE_LOCK:
        if len(_PROTOTYPES) >= _MAX_PROTOTYPES:
            _PROTOTYPES.pop(next(iter(_PROTOTYPES)))
        _PROTOTYPES[(real_path, actual_sha, stamp)] = prototype
    return prototype.copy()


def resolve_run_validation_snapshot_copy(
    run_root: Path,
    *,
    include_document_navigation: bool = True,
) -> tuple[ValidationSnapshot, Path, str] | None:
    """Resolve the sealed gather-point snapshot for ``run_root`` and return a fresh ``.copy()``."""
    from appsec_review.runtime.artifacts import completed_instances

    resolved_run_root = Path(run_root).resolve()
    candidates: list[str] = []
    if include_document_navigation:
        candidates.append("job_document_issue_analysis")
    candidates.append("job_review_data_indexing")

    for job_id in candidates:
        for inst, cur_dir, _status in completed_instances(resolved_run_root, job_id):
            snap_file = cur_dir / "out" / "validation_snapshot" / "validation-snapshot.json"
            if not snap_file.is_file() or snap_file.is_symlink():
                continue
            canonical_path = (
                resolved_run_root
                / "jobs"
                / job_id
                / inst
                / "current"
                / "out"
                / "validation_snapshot"
                / "validation-snapshot.json"
            )
            try:
                expected_sha: str | None = None
                res_file = cur_dir / "result.json"
                if res_file.is_file() and not res_file.is_symlink():
                    res_doc = json.loads(res_file.read_text(encoding="utf-8"))
                    outputs = res_doc.get("outputs") if isinstance(res_doc, Mapping) else None
                    if isinstance(outputs, Mapping):
                        for unit_out in outputs.values():
                            if isinstance(unit_out, Mapping) and isinstance(
                                unit_out.get("validation_snapshot"), Mapping
                            ):
                                pin = unit_out["validation_snapshot"].get("sha256")
                                if isinstance(pin, str) and _HASH_RE.fullmatch(pin):
                                    expected_sha = pin
                                    break
                snap_copy = load_validation_snapshot_copy(
                    resolved_run_root, canonical_path, expected_sha256=expected_sha
                )
                return snap_copy, canonical_path, snap_copy.snapshot_sha256
            except (OSError, ValueError, KeyError, TypeError):
                continue
    return None
