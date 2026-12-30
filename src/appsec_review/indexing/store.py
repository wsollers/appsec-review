"""Hash-verified, read-only access to accepted handoffs and immutable index shards.

Everything here runs inside an indexing job, never during an inference-time retrieval call. Shard
content is producer data: it is read as rows and never interpreted as instructions.
"""

from __future__ import annotations

from collections.abc import Iterable, Iterator, Mapping, Sequence
from contextlib import closing, suppress
from dataclasses import dataclass, replace
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import stat
import threading
import time
from typing import Any

from appsec_review.observability.spans import count_work
from appsec_review.retrieval.index import (
    ENTITIES_IDENTITY_INDEX_SQL,
    MANIFEST_SCHEMA,
    IndexIdentity,
    IndexSelection,
    _selection_identity,
    load_verified_manifest,
    open_selected_shard,
)
from appsec_review.retrieval.model import canonical_json
from appsec_review.storage import atomic_bytes, file_sha256
from appsec_review.storage.whole_file import read_file_bytes

_ORIG_FILE_SHA256 = file_sha256
_NON_JSON_HANDOFF_EXTENSIONS: frozenset[str] = frozenset({
    ".sqlite", ".db", ".jsonl", ".bin", ".bc", ".o", ".a", ".so",
    ".tar", ".gz", ".zst", ".pdf", ".svg", ".html", ".tex",
    ".wasm", ".tm7", ".pyc", ".lock", ".sqlite-wal", ".sqlite-shm",
})
_OMIT_OUTPUT_EXTENSIONS: frozenset[str] = frozenset({
    ".sqlite", ".db", ".jsonl", ".sqlite-wal", ".sqlite-shm", ".lock",
})
_MAX_HANDOFF_JSON_BYTES = 32 * 1024 * 1024
_MAX_INLINE_GUARD_BYTES = 65_536
_COARSE_CLOCK_WINDOW_NS = 25_000_000
_MAX_HANDOFF_MEMO_ENTRIES = 8
_MAX_HANDOFF_MEMO_BYTES = 4 * 1024 * 1024
_MAX_OUTLINE_MEMO_ENTRIES = 64
_MAX_OUTLINE_MEMO_BYTES = 32 * 1024 * 1024
_GUARD_MEMO_BYTES = 512
_OUTLINE_SCHEMA = "appsec-review/handoff-outlines/1"

FileStatStamp = tuple[str, int, int, int, int, int, int]


@dataclass(frozen=True, slots=True)
class _TrackedFileGuard:
    stamp: FileStatStamp
    sha256: str | None = None
    guard_bytes: bytes | None = None


@dataclass(frozen=True, slots=True)
class _CachedHandoffEntry:
    job_id: str
    instance_targets: tuple[tuple[str, str], ...]
    symlink_targets: tuple[tuple[str, str | None], ...]
    file_guards: tuple[_TrackedFileGuard, ...]
    dir_stamps: tuple[FileStatStamp, ...]
    absent_paths: tuple[str, ...]
    handoff_bytes: bytes
    sha256: str
    path: str
    # Size of the full handoff; larger than ``handoff_bytes`` only for an outline.
    full_size: int = 0

    def materialize(self) -> "AcceptedHandoff":
        return AcceptedHandoff(
            self.job_id,
            json.loads(self.handoff_bytes.decode("utf-8")),
            self.sha256,
            self.path,
        )


_HANDOFF_MEMO_LOCK = threading.RLock()
_HANDOFF_MEMO: dict[tuple[str, str], _CachedHandoffEntry] = {}
_LEGACY_HANDOFF_MEMO: dict[tuple[str, str], _CachedHandoffEntry] = {}
_OUTLINE_MEMO: dict[tuple[str, str], _CachedHandoffEntry] = {}


def _file_stat_stamp(path: Path | str, st: os.stat_result | None = None) -> FileStatStamp:
    real = os.path.realpath(path)
    s = st if st is not None else os.stat(real)
    return (real, s.st_dev, s.st_ino, stat.S_IMODE(s.st_mode), s.st_size, s.st_mtime_ns, s.st_ctime_ns)


def _live_symlink_targets(resolved_run_root: Path, job_id: str) -> tuple[tuple[str, str | None], ...]:
    jobs_dir = resolved_run_root / "jobs" / job_id
    if not jobs_dir.is_dir() or jobs_dir.is_symlink():
        return ()
    try:
        with os.scandir(jobs_dir) as it:
            children = sorted(it, key=lambda e: e.name)
    except OSError:
        return ()
    entries: list[tuple[str, str | None]] = []
    for entry in children:
        try:
            if not entry.is_dir(follow_symlinks=False):
                continue
        except OSError:
            continue
        try:
            target = os.readlink(os.path.join(entry.path, "current"))
        except OSError:
            target = None
        entries.append((entry.name, target))
    return tuple(entries)


def _guard_matches_disk(guard: _TrackedFileGuard, now_ns: int) -> bool:
    real_path = guard.stamp[0]
    try:
        st = os.lstat(real_path)
    except OSError:
        return False
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        return False
    live = (real_path, st.st_dev, st.st_ino, stat.S_IMODE(st.st_mode), st.st_size, st.st_mtime_ns, st.st_ctime_ns)
    if live != guard.stamp:
        return False
    if (live[3] & 0o222) != 0 or abs(now_ns - live[5]) <= _COARSE_CLOCK_WINDOW_NS:
        if guard.guard_bytes is not None:
            try:
                with open(real_path, "rb") as stream:
                    if stream.read(_MAX_INLINE_GUARD_BYTES + 1) != guard.guard_bytes:
                        return False
            except OSError:
                return False
        elif guard.sha256 is not None:
            try:
                if file_sha256(Path(real_path)) != guard.sha256:
                    return False
            except (OSError, ValueError):
                return False
    return True


def _verify_cached_entry(
    resolved_run_root: Path,
    job_id: str,
    entry: _CachedHandoffEntry,
    *,
    instance_targets: tuple[tuple[str, str], ...] | None = None,
) -> "AcceptedHandoff | None":
    if instance_targets is not None and instance_targets != entry.instance_targets:
        return None
    if _live_symlink_targets(resolved_run_root, job_id) != entry.symlink_targets:
        return None
    for absent in entry.absent_paths:
        if os.path.lexists(absent):
            return None
    for dstamp in entry.dir_stamps:
        try:
            st = os.lstat(dstamp[0])
        except OSError:
            return None
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
            return None
        if (dstamp[0], st.st_dev, st.st_ino, stat.S_IMODE(st.st_mode), st.st_size, st.st_mtime_ns, st.st_ctime_ns) != dstamp:
            return None
    now_ns = time.time_ns()
    for fguard in entry.file_guards:
        if not _guard_matches_disk(fguard, now_ns):
            return None
    return entry.materialize()


def _entry_memo_bytes(entry: _CachedHandoffEntry) -> int:
    return len(entry.handoff_bytes) + sum(
        len(g.guard_bytes) for g in entry.file_guards if g.guard_bytes is not None
    )


def _total_memo_bytes() -> int:
    return sum(
        _entry_memo_bytes(item)
        for table in (_HANDOFF_MEMO, _LEGACY_HANDOFF_MEMO)
        for item in table.values()
    )


def _store_memo_entry(memo: dict[tuple[str, str], _CachedHandoffEntry], key: tuple[str, str], entry: _CachedHandoffEntry) -> None:
    entry_size = _entry_memo_bytes(entry)
    with _HANDOFF_MEMO_LOCK:
        memo.pop(key, None)
        if entry_size > _MAX_HANDOFF_MEMO_BYTES or _MAX_HANDOFF_MEMO_ENTRIES <= 0:
            return
        while memo and (
            len(memo) >= _MAX_HANDOFF_MEMO_ENTRIES
            or _total_memo_bytes() + entry_size > _MAX_HANDOFF_MEMO_BYTES
        ):
            memo.pop(next(iter(memo)), None)
        other = _LEGACY_HANDOFF_MEMO if memo is _HANDOFF_MEMO else _HANDOFF_MEMO
        while other and _total_memo_bytes() + entry_size > _MAX_HANDOFF_MEMO_BYTES:
            other.pop(next(iter(other)), None)
        memo[key] = entry


def _canonical_parts(payload: Mapping[str, Any]) -> Iterator[bytes]:
    """``canonical_json(payload)`` in pieces, so that a large handoff is never held twice as text."""
    yield b"{"
    for position, key in enumerate(sorted(payload)):
        yield (b"," if position else b"") + canonical_json(key) + b":"
        value = payload[key]
        if key == "outputs":
            yield b"{"
            for index, name in enumerate(sorted(value)):
                yield (b"," if index else b"") + canonical_json(name) + b":"
                yield canonical_json(value[name])
            yield b"}"
        else:
            yield canonical_json(value)
    yield b"}"


def _digest_and_small_bytes(payload: Mapping[str, Any]) -> tuple[str, int, bytes | None]:
    """The digest and size of the canonical handoff, and its bytes when they are small enough to keep."""
    hasher, size, kept = hashlib.sha256(), 0, []
    for part in _canonical_parts(payload):
        hasher.update(part)
        size += len(part)
        if size <= _MAX_HANDOFF_MEMO_BYTES:
            kept.append(part)
        else:
            kept.clear()
    return hasher.hexdigest(), size, b"".join(kept) if size <= _MAX_HANDOFF_MEMO_BYTES else None


def _outline_bytes(handoff: Mapping[str, Any]) -> bytes:
    """The handoff without its unit bodies; of ``outputs`` only the references that callers follow."""
    outputs: dict[str, dict[str, Any]] = {}
    raw = handoff.get("outputs")
    for name, value in raw.items() if isinstance(raw, Mapping) else ():
        if not isinstance(value, Mapping):
            continue
        keep = ("index_manifest", "artifact") if name == "execution.scopes" else ("index_manifest",)
        if refs := {key: value[key] for key in keep if isinstance(value.get(key), Mapping)}:
            outputs[name] = refs
    return canonical_json({**handoff, "outputs": outputs})


def _outline_memo_bytes(entry: _CachedHandoffEntry) -> int:
    return len(entry.handoff_bytes) + _GUARD_MEMO_BYTES * (len(entry.file_guards) + len(entry.dir_stamps))


def _store_outline(key: tuple[str, str], entry: _CachedHandoffEntry) -> None:
    size = _outline_memo_bytes(entry)
    with _HANDOFF_MEMO_LOCK:
        _OUTLINE_MEMO.pop(key, None)
        if size > _MAX_OUTLINE_MEMO_BYTES:
            return
        total = sum(map(_outline_memo_bytes, _OUTLINE_MEMO.values()))
        while _OUTLINE_MEMO and (len(_OUTLINE_MEMO) >= _MAX_OUTLINE_MEMO_ENTRIES
                                 or total + size > _MAX_OUTLINE_MEMO_BYTES):
            total -= _outline_memo_bytes(_OUTLINE_MEMO.pop(next(iter(_OUTLINE_MEMO))))
        _OUTLINE_MEMO[key] = entry


def clear_handoff_memo() -> None:
    """Clear all in-memory handoff and outline cache entries."""
    with _HANDOFF_MEMO_LOCK:
        _OUTLINE_MEMO.clear()
        _HANDOFF_MEMO.clear()
        _LEGACY_HANDOFF_MEMO.clear()


def _invalidate_validation_alias(val: Any, stamp: FileStatStamp) -> None:
    if val is None:
        return
    alias_key = (stamp[1], stamp[2], stamp[4], stamp[5], stamp[6])
    rkey = ("handoff-file-sha256", stamp[0], "")
    with val.lock:
        val.aliases.pop(alias_key, None)
        val.records.pop(rkey, None)


def _verified_or_observed_file(
    resolved_run_root: Path,
    path: Path,
    val: Any,
    *,
    st: os.stat_result | None = None,
    need_bytes: bool = False,
) -> tuple[str, _TrackedFileGuard, bytes | None]:
    from appsec_review.storage.validation import observed_digest, verified_digest

    before = _file_stat_stamp(path, st)
    raw_bytes: bytes | None = None
    if need_bytes or before[4] <= _MAX_INLINE_GUARD_BYTES:
        try:
            raw_bytes = read_file_bytes(path)
        except OSError:
            raw_bytes = None
    inline_sha = (
        hashlib.sha256(raw_bytes).hexdigest()
        if (raw_bytes is not None and len(raw_bytes) <= _MAX_INLINE_GUARD_BYTES)
        else None
    )
    ret_bytes = raw_bytes if need_bytes else None

    def observed_sha256() -> str:
        # The bytes the caller will decode are the ones to hash; reading a large file twice is waste.
        if raw_bytes is not None and file_sha256 is _ORIG_FILE_SHA256:
            return inline_sha or hashlib.sha256(raw_bytes).hexdigest()
        return file_sha256(path)

    if val is not None:
        rkey = ("handoff-file-sha256", before[0], "")
        with val.lock:
            cached = val.records.get(rkey)
        if cached is not None:
            cached_guard, cached_sha = cached
            if (
                isinstance(cached_guard, _TrackedFileGuard)
                and cached_guard.stamp == before
                and (inline_sha is None or cached_guard.sha256 is None or cached_guard.sha256 == inline_sha)
            ):
                if val.snapshot is not None:
                    verified_digest(resolved_run_root, path, cached_sha)
                return cached_sha, _TrackedFileGuard(before, cached_sha, None), ret_bytes
            _invalidate_validation_alias(val, before)

        if file_sha256 is _ORIG_FILE_SHA256:
            if val.snapshot is not None:
                verified = val.snapshot.verify_run_file(path)
                if verified is not None:
                    sha = verified[1].sha256
                    guard = _TrackedFileGuard(before, sha, None)
                    with val.lock:
                        val.records[rkey] = (guard, sha)
                    return sha, guard, ret_bytes
            alias_key = (before[1], before[2], before[4], before[5], before[6])
            with val.lock:
                alias_hit = val.aliases.get(alias_key)
            if alias_hit is not None and (inline_sha is None or inline_sha == alias_hit):
                sha = observed_digest(resolved_run_root, path)
                guard = _TrackedFileGuard(before, sha, None)
                with val.lock:
                    val.records[rkey] = (guard, sha)
                return sha, guard, ret_bytes
            if alias_hit is not None:
                _invalidate_validation_alias(val, before)

        sha = observed_sha256()
        after = _file_stat_stamp(path)
        guard = _TrackedFileGuard(after, sha, None)
        if after == before:
            try:
                val.remember(path, sha)
            except ValueError:
                pass
            with val.lock:
                val.records[rkey] = (guard, sha)
        return sha, guard, ret_bytes

    sha = observed_sha256()
    after = _file_stat_stamp(path)
    return sha, _TrackedFileGuard(after, sha, None), ret_bytes


def _read_tracked_small_json(path: Path) -> tuple[Mapping[str, Any] | None, _TrackedFileGuard | None]:
    try:
        st = path.stat()
        raw = path.read_bytes()
    except OSError:
        return None, None
    stamp = _file_stat_stamp(path, st)
    sha = hashlib.sha256(raw).hexdigest()
    try:
        loaded = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        loaded = None
    return (loaded if isinstance(loaded, Mapping) else None), _TrackedFileGuard(stamp, sha, None)


def digest(value: Any) -> str:
    return hashlib.sha256(canonical_json(value)).hexdigest()


@dataclass(frozen=True, slots=True)
class AcceptedHandoff:
    job_id: str
    handoff: Mapping[str, Any]
    sha256: str
    path: str

    def as_tuple(self) -> tuple[Mapping[str, Any], str]:
        return self.handoff, self.sha256

    def get(self, key: str, default: Any = None) -> Any:
        return self.handoff.get(key, default)


def _synthetic_handoff_from_instances(run_root: Path, job_id: str) -> AcceptedHandoff | None:
    from appsec_review.jobs.artifacts import ARTIFACTS_BY_JOB
    from appsec_review.runtime.artifacts import completed_instances
    from appsec_review.runtime.unit_results import unit_result_of, unit_result_path
    from appsec_review.storage.validation import current_validation

    resolved_run_root = Path(run_root).resolve()
    instances = completed_instances(resolved_run_root, job_id)
    if not instances:
        return None

    instance_targets = tuple((inst, os.path.realpath(cur_dir)) for inst, cur_dir, _ in instances)
    memo_key = (os.path.realpath(resolved_run_root), job_id)
    with _HANDOFF_MEMO_LOCK:
        cached_entry = _HANDOFF_MEMO.get(memo_key)
    if cached_entry is not None:
        hit = _verify_cached_entry(
            resolved_run_root,
            job_id,
            cached_entry,
            instance_targets=instance_targets,
        )
        if hit is not None:
            return hit

    val = current_validation(resolved_run_root)
    job_artifacts = ARTIFACTS_BY_JOB.get(job_id, ())
    dir_artifact_names = {a.name for a in job_artifacts if a.kind == "dir"}
    primary_inst, primary_dir_raw, primary_status = next(
        (item for item in instances if item[0] == "default"),
        instances[0],
    )
    primary_dir = Path(primary_dir_raw).resolve()
    first_attempt_id = str(primary_status.get("attempt_id") or primary_dir.name)
    primary_status_path = primary_dir / "status.json"
    first_status_rel = (
        primary_status_path.relative_to(resolved_run_root).as_posix()
        if primary_status_path.exists()
        else f"jobs/{job_id}/{primary_inst}/current/status.json"
    )
    source_fingerprint = str(primary_status.get("source_fingerprint") or "none")
    job_config_sha256 = str(primary_status.get("job_config_sha256") or "")

    file_guards: list[_TrackedFileGuard] = []
    referenced: list[_TrackedFileGuard] = []
    dir_stamps: list[FileStatStamp] = []
    absent_paths: list[str] = []

    jobs_job_dir = resolved_run_root / "jobs" / job_id
    if jobs_job_dir.is_dir() and not jobs_job_dir.is_symlink():
        try:
            dir_stamps.append(_file_stat_stamp(jobs_job_dir))
        except OSError:
            pass

    artifacts: list[dict[str, Any]] = []
    outputs: dict[str, dict[str, Any]] = {}
    statuses: list[str] = []
    first_result_rel = ""

    for inst, current_dir_raw, status in instances:
        current_dir = Path(current_dir_raw).resolve()
        try:
            dir_stamps.append(_file_stat_stamp(current_dir))
        except OSError:
            pass
        status_file = current_dir / "status.json"
        if status_file.is_file() and not status_file.is_symlink():
            _, st_guard = _read_tracked_small_json(status_file)
            if st_guard is not None:
                file_guards.append(st_guard)

        statuses.append(str(status.get("terminal_status") or "SUCCEEDED"))
        result_path = current_dir / "result.json"
        if result_path.is_file() and not result_path.is_symlink():
            rel_res = result_path.relative_to(resolved_run_root).as_posix()
            if inst == primary_inst or not first_result_rel:
                first_result_rel = rel_res
            res_st = result_path.stat()
            res_sha, res_guard, res_raw = _verified_or_observed_file(
                resolved_run_root, result_path, val, st=res_st, need_bytes=True
            )
            file_guards.append(res_guard)
            artifacts.append({
                "path": rel_res,
                "sha256": res_sha,
                "size_bytes": res_st.st_size,
            })
            res_doc: Any = None
            if res_raw is not None:
                try:
                    res_doc = json.loads(res_raw.decode("utf-8"))
                except (UnicodeDecodeError, ValueError):
                    res_doc = None
                del res_raw
            if isinstance(res_doc, Mapping):
                raw_outputs = res_doc.get("outputs")
                if isinstance(raw_outputs, Mapping):
                    for unit_key, unit_val in raw_outputs.items():
                        if isinstance(unit_val, Mapping):
                            if (unit_ref := unit_result_of(unit_val)) is not None:
                                unit_file = unit_result_path(resolved_run_root, unit_ref)
                                unit_st = unit_file.stat()
                                unit_sha, unit_guard, _ = _verified_or_observed_file(
                                    resolved_run_root, unit_file, val, st=unit_st)
                                if unit_sha != unit_ref["sha256"]:
                                    raise ValueError(
                                        f"completed unit result hash mismatch: {unit_ref['path']}")
                                referenced.append(unit_guard)
                                artifacts.append({"path": str(unit_ref["path"]), "sha256": unit_sha,
                                                  "size_bytes": unit_st.st_size})
                            prefix = "" if inst == "default" else f"{inst}."
                            outputs.setdefault(f"{prefix}{unit_key}", dict(unit_val))
        else:
            absent_paths.append(str(result_path))

        out_root = current_dir / "out"
        if out_root.is_dir() and not out_root.is_symlink():
            try:
                dir_stamps.append(_file_stat_stamp(out_root))
                with os.scandir(out_root) as out_it:
                    artifact_entries = sorted(
                        (e for e in out_it if e.is_dir(follow_symlinks=False)),
                        key=lambda e: e.name,
                    )
            except OSError:
                artifact_entries = []

            for art_entry in artifact_entries:
                artifact_dir = Path(art_entry.path)
                art_name = art_entry.name
                if art_name in dir_artifact_names:
                    rel_dir = artifact_dir.relative_to(resolved_run_root).as_posix()
                    outputs[f"{inst}.{art_name}"] = {
                        "directory": {"path": rel_dir, "kind": "dir"}
                    }
                    continue
                allow_audit_jsonl = (
                    job_id == "job_inference_security_review"
                    and art_name in {"review_decision_audit", "review_audit_continuations", "claim_ledger", "review_cells"}
                )
                art_dir_str = str(artifact_dir)
                for dirpath_str, dirnames, filenames in os.walk(art_dir_str, topdown=True, followlinks=False):
                    dirnames.sort()
                    try:
                        dir_stamps.append(_file_stat_stamp(dirpath_str))
                    except OSError:
                        continue
                    is_shallow_art_dir = dirpath_str == art_dir_str
                    rel_dir_prefix = Path(dirpath_str).relative_to(resolved_run_root).as_posix()
                    for fname in sorted(filenames):
                        if fname.startswith((".tmp-", ".publish-")) or fname.endswith(".lock"):
                            continue
                        fpath_str = os.path.join(dirpath_str, fname)
                        try:
                            fst = os.lstat(fpath_str)
                        except OSError:
                            continue
                        if stat.S_ISLNK(fst.st_mode) or not stat.S_ISREG(fst.st_mode):
                            continue
                        ext = os.path.splitext(fname)[1].lower()
                        rel = f"{rel_dir_prefix}/{fname}"
                        key = f"{inst}.{art_name}.{fname}"
                        is_audit_jsonl = allow_audit_jsonl and ext == ".jsonl"
                        if (ext in _NON_JSON_HANDOFF_EXTENSIONS or ext != ".json") and not is_audit_jsonl:
                            if ext not in _OMIT_OUTPUT_EXTENSIONS:
                                outputs.setdefault(key, {"artifact": {"path": rel}})
                            continue
                        if fst.st_size > _MAX_HANDOFF_JSON_BYTES:
                            outputs.setdefault(key, {"artifact": {"path": rel, "size_bytes": fst.st_size}})
                            continue
                        file_path = Path(fpath_str)
                        check_manifest = ext == ".json" and is_shallow_art_dir
                        sha, fguard, fbytes = _verified_or_observed_file(
                            resolved_run_root, file_path, val, st=fst, need_bytes=check_manifest
                        )
                        file_guards.append(fguard)
                        ref = {"path": rel, "sha256": sha, "size_bytes": fst.st_size}
                        artifacts.append(ref)
                        if check_manifest and fbytes is not None:
                            try:
                                raw_doc = json.loads(fbytes.decode("utf-8"))
                            except (UnicodeDecodeError, ValueError):
                                raw_doc = None
                            if isinstance(raw_doc, Mapping) and raw_doc.get("schema") == MANIFEST_SCHEMA:
                                outputs[key] = {"index_manifest": ref}
                                if inst == "default":
                                    outputs.setdefault("acceptance.publish_handoff", {"index_manifest": ref})
                                continue
                        outputs[key] = {"artifact": ref}
        else:
            absent_paths.append(str(out_root))

    known_paths = {str(item["path"]) for item in artifacts if isinstance(item.get("path"), str)}
    # Rows name the same target files again and again; each path is looked up in the run only once.
    not_in_run: set[str] = set()

    def _collect_output_refs(node: Any, *, allow_missing_file: bool = False) -> None:
        if isinstance(node, Mapping):
            raw_p = node.get("path")
            raw_sha = node.get("sha256")
            if isinstance(raw_p, str) and raw_p and isinstance(raw_sha, str) and len(raw_sha) == 64:
                if raw_p not in known_paths and (allow_missing_file or raw_p not in not_in_run):
                    cand_file = (resolved_run_root / raw_p).resolve()
                    in_run = resolved_run_root in cand_file.parents and cand_file.is_file()
                    if in_run or allow_missing_file:
                        entry: dict[str, Any] = {"path": raw_p, "sha256": raw_sha}
                        if in_run:
                            cst = cand_file.stat()
                            entry["size_bytes"] = cst.st_size
                            referenced.append(_TrackedFileGuard(_file_stat_stamp(cand_file, cst), raw_sha, None))
                        elif isinstance(node.get("size_bytes"), int):
                            entry["size_bytes"] = node["size_bytes"]
                        artifacts.append(entry)
                        known_paths.add(raw_p)
                    else:
                        not_in_run.add(raw_p)
            for child in node.values():
                _collect_output_refs(child)
        elif isinstance(node, (list, tuple)):
            for child in node:
                _collect_output_refs(child)

    collected_manifests: set[str] = set()

    def _collect_manifest_index_refs(manifest_ref: Mapping[str, Any]) -> None:
        m_rel = manifest_ref.get("path")
        if not isinstance(m_rel, str) or not m_rel or m_rel in collected_manifests:
            return
        collected_manifests.add(m_rel)
        m_file = (resolved_run_root / m_rel).resolve()
        if resolved_run_root not in m_file.parents or not m_file.is_file() or m_file.is_symlink():
            return
        m_doc, m_guard = _read_tracked_small_json(m_file)
        if m_guard is not None:
            file_guards.append(m_guard)
        if not isinstance(m_doc, Mapping) or m_doc.get("schema") != MANIFEST_SCHEMA:
            return
        job_prefix = f"jobs/{job_id}/"
        for idx_entry in m_doc.get("indexes", ()):
            if not isinstance(idx_entry, Mapping):
                continue
            idx_rel = idx_entry.get("relative_path")
            idx_sha = idx_entry.get("sha256")
            prod_job = (idx_entry.get("producer") or {}).get("job") if isinstance(idx_entry.get("producer"), Mapping) else None
            if (
                isinstance(idx_rel, str)
                and isinstance(idx_sha, str)
                and len(idx_sha) == 64
                and (prod_job == job_id or idx_rel.startswith(job_prefix))
            ):
                _collect_output_refs({"path": idx_rel, "sha256": idx_sha})

    published_acceptance = outputs.get("acceptance.publish_handoff")
    raw_manifest = (
        published_acceptance.get("index_manifest")
        if isinstance(published_acceptance, Mapping)
        else None
    )
    if isinstance(raw_manifest, Mapping):
        _collect_output_refs(raw_manifest, allow_missing_file=True)
        _collect_manifest_index_refs(raw_manifest)
    for out_val in outputs.values():
        if isinstance(out_val, Mapping) and isinstance(out_val.get("index_manifest"), Mapping):
            _collect_manifest_index_refs(out_val["index_manifest"])
    _collect_output_refs(outputs)

    claim_doc: Mapping[str, Any] = {}
    claim_path = primary_dir / "claim.json"
    if claim_path.is_file() and not claim_path.is_symlink():
        loaded_claim, claim_guard = _read_tracked_small_json(claim_path)
        if loaded_claim is not None:
            claim_doc = loaded_claim
        if claim_guard is not None:
            file_guards.append(claim_guard)
    else:
        absent_paths.append(str(claim_path))

    resolved_config_sha256 = str(primary_status.get("resolved_config_sha256") or "")
    if not resolved_config_sha256 and claim_doc.get("resolved_config_sha256"):
        resolved_config_sha256 = str(claim_doc["resolved_config_sha256"])
    if not resolved_config_sha256:
        cfg_manifest_path = resolved_run_root / "data" / "configuration" / "manifest.json"
        if cfg_manifest_path.is_file() and not cfg_manifest_path.is_symlink():
            cfg_doc, cfg_guard = _read_tracked_small_json(cfg_manifest_path)
            if cfg_guard is not None:
                file_guards.append(cfg_guard)
            if cfg_doc is not None and cfg_doc.get("resolved_sha256"):
                resolved_config_sha256 = str(cfg_doc["resolved_sha256"])
        else:
            absent_paths.append(str(cfg_manifest_path))

    target_snapshot: str | None = None if source_fingerprint == "none" else source_fingerprint
    if target_snapshot is None:
        ev_snap = claim_doc.get("evidence_target_snapshot")
        if ev_snap not in (None, "", "none"):
            target_snapshot = str(ev_snap)

    completion = (
        "SUCCEEDED"
        if all(s == "SUCCEEDED" for s in statuses)
        else "COMPLETED_WITH_GAPS"
    )
    resolving_paths: dict[str, str] = {"status": first_status_rel}
    if first_result_rel:
        resolving_paths["result"] = first_result_rel
    payload: dict[str, Any] = {
        "run_id": resolved_run_root.name,
        "job_id": job_id,
        "attempt_id": first_attempt_id,
        "status": "ACCEPTED",
        "completion_status": completion,
        "execution_status": completion,
        "source_fingerprint": source_fingerprint,
        "target_snapshot": target_snapshot,
        "job_config_sha256": job_config_sha256,
        "resolving_paths": resolving_paths,
        "artifacts": artifacts,
        "outputs": outputs,
        "instances": [inst for inst, _, _ in instances],
    }
    if resolved_config_sha256:
        payload["resolved_config_sha256"] = resolved_config_sha256
    entry = _CachedHandoffEntry(
        job_id=job_id,
        instance_targets=instance_targets,
        symlink_targets=_live_symlink_targets(resolved_run_root, job_id),
        # A full load does not read the files a result only refers to, so an outline need not either.
        file_guards=(*file_guards, *(replace(guard, sha256=None) for guard in referenced)),
        dir_stamps=tuple(dict.fromkeys(dir_stamps)),
        absent_paths=tuple(dict.fromkeys(absent_paths)),
        handoff_bytes=b"",
        sha256="",
        path=first_status_rel,
    )
    with _HANDOFF_MEMO_LOCK:
        known = _OUTLINE_MEMO.get(memo_key)
    if known is not None and known.full_size > _MAX_HANDOFF_MEMO_BYTES and known == replace(
            entry, handoff_bytes=known.handoff_bytes, sha256=known.sha256, full_size=known.full_size):
        # Built from the very same verified files, so the digest is already known.
        return AcceptedHandoff(job_id, payload, known.sha256, first_status_rel)
    raw_sha, full_size, payload_bytes = _digest_and_small_bytes(payload)
    if payload_bytes is not None:
        _store_memo_entry(_HANDOFF_MEMO, memo_key, replace(
            entry, handoff_bytes=payload_bytes, sha256=raw_sha, file_guards=(*file_guards, *referenced)))
    _store_outline(memo_key, replace(
        entry, handoff_bytes=_outline_bytes(payload), sha256=raw_sha, full_size=full_size))
    return AcceptedHandoff(job_id, payload, raw_sha, first_status_rel)


def gap_reason_text(value: Any) -> str:
    """Extract the human-readable reason string from a producer-gap/1 mapping or string."""
    if isinstance(value, Mapping):
        for key in ("reason", "summary", "detail", "message", "code"):
            text = value.get(key)
            if isinstance(text, str) and text:
                return text
    return str(value)


def accepted_handoff_sha256(run_root: Path, job_id: str) -> str | None:
    """``accepted_handoff(...).sha256``, without building the body when the run snapshot vouches for it."""
    from appsec_review.storage.validation import current_validation

    val = current_validation(Path(run_root).resolve())
    if val is not None and val.snapshot is not None:
        with suppress(FileNotFoundError, ValueError):
            if (sha256 := val.snapshot.verify_handoff_sha256(job_id)) is not None:
                count_work("handoff_validations")
                return sha256
    accepted = accepted_handoff_outline(run_root, job_id)
    return None if accepted is None else accepted.sha256


def accepted_handoff_outline(run_root: Path, job_id: str) -> AcceptedHandoff | None:
    """``accepted_handoff`` without the unit bodies in ``outputs``, for callers that do not read them.

    Path, digest, ``artifacts`` and every other key are the full handoff's own. ``outputs`` holds only
    index manifest references and the ``execution.scopes`` artifact. The first call reads the whole
    result; later calls in this process, or after ``admit_handoff_outlines``, recheck the files the
    handoff was built from and read the whole result again as soon as one of them differs.
    """
    from appsec_review.runtime.artifacts import completed_instances
    from appsec_review.storage.validation import current_validation

    resolved_run_root = Path(run_root).resolve()
    val = current_validation(resolved_run_root)
    if val is None or val.snapshot is None:
        with _HANDOFF_MEMO_LOCK:
            known = _OUTLINE_MEMO.get((os.path.realpath(resolved_run_root), job_id))
        if known is not None:
            targets = tuple((inst, os.path.realpath(current))
                            for inst, current, _ in completed_instances(resolved_run_root, job_id))
            hit = _verify_cached_entry(resolved_run_root, job_id, known, instance_targets=targets)
            if hit is not None:
                count_work("handoff_validations")
                return hit
    accepted = accepted_handoff(resolved_run_root, job_id)
    return None if accepted is None else AcceptedHandoff(
        job_id, json.loads(_outline_bytes(accepted.handoff)), accepted.sha256, accepted.path)


def save_handoff_outlines(run_root: Path, attempt_root: Path) -> dict[str, str]:
    """Write the outlines this process holds for a later process of the same attempt.

    The returned reference belongs in the unit's output, which binds the file to its digest.
    """
    root = os.path.realpath(run_root)

    def relative(path: str) -> str:
        return Path(path).relative_to(root).as_posix()

    with _HANDOFF_MEMO_LOCK:
        held = sorted((key[1], entry) for key, entry in _OUTLINE_MEMO.items() if key[0] == root)
    outlines: dict[str, Any] = {}
    for job_id, entry in held:
        try:
            outlines[job_id] = {
                "sha256": entry.sha256, "path": entry.path, "full_size": entry.full_size,
                "instances": [[name, relative(target)] for name, target in entry.instance_targets],
                "current": [list(item) for item in entry.symlink_targets],
                "files": [[relative(guard.stamp[0]), *guard.stamp[1:], guard.sha256] for guard in entry.file_guards],
                "directories": [[relative(stamp[0]), *stamp[1:]] for stamp in entry.dir_stamps],
                "absent": [relative(path) for path in entry.absent_paths],
                "handoff": json.loads(entry.handoff_bytes),
            }
        except ValueError:
            continue
    payload = canonical_json({"schema": _OUTLINE_SCHEMA, "outlines": outlines})
    path = Path(attempt_root) / "metadata" / "handoff-outlines.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    atomic_bytes(path, payload)
    return {"file": path.relative_to(run_root).as_posix(), "digest": hashlib.sha256(payload).hexdigest()}


def admit_handoff_outlines(run_root: Path, reference: Mapping[str, Any] | None) -> None:
    """Take over the outlines of an earlier unit; each use still rechecks the files behind them.

    Without a reference (an older checkpoint) or its file, handoffs are read in full as before.
    """
    if reference is None:
        return
    root = os.path.realpath(run_root)
    try:
        payload = read_file_bytes(Path(root) / str(reference["file"]))
    except FileNotFoundError:
        return
    if hashlib.sha256(payload).hexdigest() != reference["digest"]:
        raise ValueError("handoff outlines changed after they were written")
    document = json.loads(payload)
    if document.get("schema") != _OUTLINE_SCHEMA:
        return

    def absolute(relative: str) -> str:
        return os.path.join(root, *relative.split("/"))

    for job_id, item in document["outlines"].items():
        _store_outline((root, job_id), _CachedHandoffEntry(
            job_id=job_id,
            instance_targets=tuple((name, absolute(target)) for name, target in item["instances"]),
            symlink_targets=tuple((name, target) for name, target in item["current"]),
            file_guards=tuple(_TrackedFileGuard((absolute(path), *stamp), sha256)
                              for path, *stamp, sha256 in item["files"]),
            dir_stamps=tuple((absolute(path), *stamp) for path, *stamp in item["directories"]),
            absent_paths=tuple(absolute(path) for path in item["absent"]),
            handoff_bytes=canonical_json(item["handoff"]),
            sha256=item["sha256"],
            path=item["path"],
            full_size=item["full_size"],
        ))


def accepted_handoff(run_root: Path, job_id: str) -> AcceptedHandoff | None:
    """Return the completed output summary of ``job_id``, or ``None`` when it has not run."""
    from appsec_review.storage.validation import current_validation

    resolved_run_root = Path(run_root).resolve()
    val = current_validation(resolved_run_root)
    if val is not None and val.snapshot is not None:
        try:
            snap_handoff = val.snapshot.verify_handoff(job_id)
        except (FileNotFoundError, ValueError):
            snap_handoff = None
        if snap_handoff is not None:
            count_work("handoff_validations")
            return snap_handoff
    modern = _synthetic_handoff_from_instances(resolved_run_root, job_id)
    if modern is not None:
        count_work("handoff_validations")
        return modern
    latest_path = resolved_run_root / "data" / "jobs" / job_id / "latest.json"
    if not latest_path.is_file() or latest_path.is_symlink():
        return None
    memo_key = (os.path.realpath(resolved_run_root), job_id)
    with _HANDOFF_MEMO_LOCK:
        legacy_cached = _LEGACY_HANDOFF_MEMO.get(memo_key)
    if legacy_cached is not None:
        hit = _verify_cached_entry(resolved_run_root, job_id, legacy_cached)
        if hit is not None:
            count_work("handoff_validations")
            return hit
    try:
        latest_doc, latest_guard = _read_tracked_small_json(latest_path)
        if latest_doc is None or latest_guard is None:
            return None
        rel = str(latest_doc.get("handoff_path") or "")
        handoff_path = (resolved_run_root / rel).resolve()
        if resolved_run_root not in handoff_path.parents or not handoff_path.is_file():
            return None
        hst = handoff_path.stat()
        hsha, hguard, hraw = _verified_or_observed_file(
            resolved_run_root, handoff_path, val, st=hst, need_bytes=True
        )
        if hraw is None:
            return None
        handoff = json.loads(hraw.decode("utf-8"))
        if not isinstance(handoff, Mapping):
            return None
        entry = _CachedHandoffEntry(
            job_id=job_id,
            instance_targets=(),
            symlink_targets=_live_symlink_targets(resolved_run_root, job_id),
            file_guards=(latest_guard, hguard),
            dir_stamps=(),
            absent_paths=(),
            handoff_bytes=b"",
            sha256=hsha,
            path=rel,
        )
        if len(hraw) <= _MAX_HANDOFF_MEMO_BYTES:
            _store_memo_entry(_LEGACY_HANDOFF_MEMO, memo_key, replace(entry, handoff_bytes=canonical_json(handoff)))
        _store_outline(memo_key, replace(entry, handoff_bytes=_outline_bytes(handoff), full_size=len(hraw)))
        count_work("handoff_validations")
        return AcceptedHandoff(job_id, handoff, hsha, rel)
    except (OSError, ValueError, TypeError):
        return None


def handoff_manifests(run_root: Path, handoff: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    """Verified retrieval manifests published by a completed job, in deterministic order."""
    found: dict[tuple[str, str], Mapping[str, Any]] = {}
    checked: set[tuple[str, str]] = set()
    for output in handoff.get("outputs", {}).values():
        reference = output.get("index_manifest") if isinstance(output, Mapping) else None
        if not isinstance(reference, Mapping) or not isinstance(reference.get("path"), str):
            continue
        # Several outputs of one job usually name the same manifest.
        if (key := (reference["path"], str(reference.get("sha256", "")))) in checked:
            continue
        checked.add(key)
        path = (run_root / reference["path"]).resolve()
        if run_root.resolve() not in path.parents or not path.is_file():
            raise ValueError("handoff index manifest is unavailable or outside the run")
        try:
            schema = json.loads(path.read_text(encoding="utf-8")).get("schema")
        except (ValueError, AttributeError):
            schema = None
        if schema != MANIFEST_SCHEMA:
            continue
        document, sha = load_verified_manifest(run_root, path, str(reference.get("sha256", "")))
        found[(reference["path"], sha)] = {"path": reference["path"], "sha256": sha, "document": document}
    return list(found.values())


def ensure_entities_identity_index(database: sqlite3.Connection) -> None:
    """Ensure writable shard connections carry the leading ``entities(identity)`` index."""
    database.execute(ENTITIES_IDENTITY_INDEX_SQL)


def shard_key(shard: Mapping[str, Any]) -> tuple[str, str]:
    return str(shard["name"]), str(shard.get("shard_id", "default"))


def as_identity(shard: Mapping[str, Any]) -> IndexIdentity:
    return IndexIdentity(**{**{key: shard[key] for key in (
        "name", "schema", "sha256", "fingerprint", "relative_path", "producer")},
        "gaps": tuple(shard.get("gaps", ())), "shard_id": str(shard.get("shard_id", "default"))})


def open_shard(run_root: Path, shard: Mapping[str, Any], *, selection: IndexSelection | None = None,
               manifest: Mapping[str, Any] | None = None,
               selection_identity: str | None = None) -> sqlite3.Connection:
    if selection is not None:
        if manifest is None:
            raise ValueError("selected store requires its verified manifest context")
        database = open_selected_shard(
            run_root,
            shard,
            selection=selection,
            manifest=manifest,
            selection_identity=selection_identity,
        )
        try:
            database.execute("PRAGMA cache_size = -2048")
        except Exception:
            database.close()
            raise
        return database
    root_real = os.path.realpath(run_root)
    root_prefix = os.path.join(root_real, "")
    real_path = os.path.realpath(os.path.join(root_real, str(shard["relative_path"])))
    if real_path == root_real or not real_path.startswith(root_prefix) or not os.path.isfile(real_path):
        raise ValueError(f"index shard is unavailable: {shard_key(shard)}")
    database = sqlite3.connect(f"file:{Path(real_path).as_posix()}?mode=ro&immutable=1", uri=True)
    try:
        database.row_factory = sqlite3.Row
        database.execute("PRAGMA cache_size = -2048")
    except Exception:
        database.close()
        raise
    return database


def shard_summary(run_root: Path, shard: Mapping[str, Any], *, selection: IndexSelection | None = None,
                  manifest: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """Counts and coverage straight from one shard; row counts are recomputed, not trusted."""
    from copy import deepcopy
    from appsec_review.storage.validation import current_validation
    validation = current_validation(run_root)
    if validation is not None and selection is None:
        if validation.snapshot is not None:
            verified = validation.snapshot.verify_shard(
                str(shard["relative_path"]), str(shard["sha256"])
            )
            if verified is not None:
                _, pre, _ = verified
                meta_map = dict(pre.metadata)
                return {
                    "entity_count": pre.entity_count,
                    "relation_count": pre.relation_count,
                    "coverage": [
                        {"area": a, "status": s, "gap": g} for a, s, g in pre.coverage
                    ],
                    "entity_kinds": json.loads(meta_map.get("entity_kind_counts", "{}")),
                    "relation_kinds": json.loads(meta_map.get("relation_kind_counts", "{}")),
                    "counts_agree": pre.counts_agree,
                    "target_snapshot": pre.target_snapshot,
                }
        summary = validation.records.get(("admitted-summary", shard["sha256"], validation.target_snapshot))
        if summary is not None:
            return deepcopy(summary)
    opened = (open_shard(run_root, shard) if selection is None else
              open_shard(run_root, shard, selection=selection, manifest=manifest))
    with closing(opened) as database:
        metadata = dict(database.execute("SELECT key, value FROM metadata"))
        entities = int(database.execute("SELECT COUNT(*) FROM entities").fetchone()[0])
        relations = int(database.execute("SELECT COUNT(*) FROM relations").fetchone()[0])
        coverage = [dict(row) for row in database.execute(
            "SELECT area, status, gap FROM coverage ORDER BY area, status, gap")]
    declared_entities = sum(json.loads(metadata.get("entity_kind_counts", "{}")).values())
    declared_relations = sum(json.loads(metadata.get("relation_kind_counts", "{}")).values())
    return {"entity_count": entities, "relation_count": relations, "coverage": coverage,
            "entity_kinds": json.loads(metadata.get("entity_kind_counts", "{}")),
            "relation_kinds": json.loads(metadata.get("relation_kind_counts", "{}")),
            "counts_agree": (entities, relations) == (declared_entities, declared_relations),
            "target_snapshot": metadata.get("target_snapshot")}


_LOCATION = ("path", "file_sha256", "start_byte", "end_byte", "start_line", "end_line", "start_column",
             "end_column", "mapping_method", "confidence", "ambiguous")
_THIRD_PARTY_SEGMENTS = (
    "third_party",
    "third-party",
    "thirdparty",
    "vendor",
    "vendors",
    "vendored",
    "node_modules",
    "bower_components",
    "external",
    "externals",
    "extern",
)
_THIRD_PARTY_SQL_EXPR = (
    "("
    + " OR ".join(
        f"INSTR('/' || LOWER(COALESCE(l.path, '')), '/{seg}/') > 0"
        for seg in _THIRD_PARTY_SEGMENTS
    )
    + " OR COALESCE(json_extract(e.payload_json, '$.disposition'), '') IN ('vendored', 'third_party')"
    + ")"
)

_SYNTAX_NODES_PAGE = 20_000
# "+" and CROSS JOIN fix the plan: the locations are read once in entity order, which needs no sort, with one
# entity lookup for each match. A page comes back as one JSON text because each row fetched takes the interpreter
# lock again, which makes several scanning threads slower than one.
_SYNTAX_NODES_SQL = """
SELECT json_group_array(json(node)) FROM (
    SELECT json_array(l.entity_id, e.name, json_extract(e.payload_json, '$.named'), l.path, l.file_sha256,
                      l.start_byte, l.end_byte, l.start_line, l.end_line, l.start_column, l.end_column) AS node
    FROM locations l CROSS JOIN entities e ON e.identity = l.entity_id
    WHERE l.entity_id > ? AND e.kind = 'ast_node' AND (
        (+l.path, l.start_line) IN (
            SELECT json_extract(file.value, '$[0]'), line.value
            FROM json_each(?) file, json_each(file.value, '$[1]') line)
        OR (+l.path, l.start_byte, l.end_byte) IN (
            SELECT json_extract(file.value, '$[0]'), json_extract(span.value, '$[0]'), json_extract(span.value, '$[1]')
            FROM json_each(?) file, json_each(file.value, '$[1]') span))
    ORDER BY l.entity_id LIMIT ?)
"""


_NAMES_AT_ONCE = 500        # identities in one statement


class ShardSet:
    """A fixed list of accepted shards with bounded, deterministic row iteration."""

    def __init__(self, run_root: Path, shards: Iterable[Mapping[str, Any]], *,
                 selection: IndexSelection | None = None, manifest: Mapping[str, Any] | None = None):
        self.run_root = Path(run_root)
        self.shards = tuple(sorted(shards, key=shard_key))
        self.selection, self.manifest = selection, manifest
        self._selected_shards = frozenset(canonical_json(shard) for shard in self.shards) if selection is not None else ()
        self._selection_identity = (
            _selection_identity(selection, manifest)
            if selection is not None and manifest is not None
            else None
        )

    def _open_shard(self, shard: Mapping[str, Any]) -> sqlite3.Connection:
        if self.selection is None:
            return open_shard(self.run_root, shard)
        if canonical_json(shard) not in self._selected_shards:
            raise ValueError("index is outside the selected store")
        return open_shard(
            self.run_root,
            shard,
            selection=self.selection,
            manifest=self.manifest,
            selection_identity=self._selection_identity,
        )

    def select(self, *, index: str | Sequence[str] | None = None, job: str | Sequence[str] | None = None,
               prefix: str | Sequence[str] | None = None,
               producer: str | Sequence[str] | None = None) -> tuple[Mapping[str, Any], ...]:
        def values(item: str | Sequence[str] | None) -> tuple[str, ...] | None:
            return None if item is None else (item,) if isinstance(item, str) else tuple(item)
        names, jobs, prefixes, producers = values(index), values(job), values(prefix), values(producer)
        return tuple(
            shard for shard in self.shards
            if (names is None or shard["name"] in names)
            and (jobs is None or shard.get("producer", {}).get("job") in jobs)
            and (prefixes is None or str(shard.get("shard_id", "default")).startswith(prefixes))
            and (producers is None or shard.get("producer", {}).get("producer") in producers))

    @staticmethod
    def identities(shards: Iterable[Mapping[str, Any]]) -> list[dict[str, str]]:
        return [{"name": str(shard["name"]), "shard_id": str(shard.get("shard_id", "default")),
                 "sha256": str(shard["sha256"])} for shard in sorted(shards, key=shard_key)]

    def entities(self, shards: Iterable[Mapping[str, Any]], *, kinds: Sequence[str] = (),
                 limit: int | None = None, paths: Sequence[str] | None = None) -> Iterator[dict[str, Any]]:
        """Yield entity rows in (shard, identity) order; ``limit`` bounds the total rows returned.

        ``paths`` returns only entities located in those files, found through the path index.
        """
        if paths is not None and limit is not None:
            raise ValueError("entity rows cannot be bounded by both paths and limit")
        return self._entity_rows(shards, kinds=kinds, limit=limit, paths=paths)

    def behavior_assignments(self, shard: Mapping[str, Any], limit: int) -> Iterator[dict[str, Any]]:
        """Page the qualified assignments, without spending the behavior bound on unrelated tags."""
        return self._entity_rows((shard,), kinds=("tag_assignment",), limit=limit, behavior_only=True)

    def _entity_rows(self, shards: Iterable[Mapping[str, Any]], *, kinds: Sequence[str],
                     limit: int | None, behavior_only: bool = False,
                     paths: Sequence[str] | None = None) -> Iterator[dict[str, Any]]:
        sorted_shards = sorted(shards, key=shard_key)
        if limit is not None and limit <= 0:
            return
        base_select = (
            "SELECT e.identity, e.kind, e.native_id, e.name, e.text, e.payload_json, "
            + ", ".join(f"l.{name}" for name in _LOCATION)
            + " FROM entities e LEFT JOIN locations l ON l.entity_id = e.identity"
        )
        base_clauses: list[str] = []
        base_params: list[Any] = []
        if kinds:
            base_clauses.append("e.kind IN (" + ",".join("?" for _ in kinds) + ")")
            base_params.extend(kinds)
        if behavior_only:
            base_clauses.append("json_type(e.payload_json, '$.evidence[0].behavior') = 'object'")

        if limit is None:
            sql = base_select
            if paths is not None:
                # CROSS JOIN fixes the join order: the few wanted locations first, then their entities.
                sql = sql.replace("FROM entities e LEFT JOIN locations l ON l.entity_id = e.identity",
                                  "FROM locations l CROSS JOIN entities e ON e.identity = l.entity_id")
                base_clauses.append("l.path IN (SELECT value FROM json_each(?))")
                base_params.append(json.dumps(list(paths)))
            if base_clauses:
                sql += " WHERE " + " AND ".join(base_clauses)
            sql += " ORDER BY e.identity"
            for shard in sorted_shards:
                with closing(self._open_shard(shard)) as database:
                    for row in database.execute(sql, base_params):
                        location = None if row["path"] is None else {name: row[name] for name in _LOCATION}
                        yield {"identity": row["identity"], "kind": row["kind"], "native_id": row["native_id"],
                               "name": row["name"], "text": row["text"], "payload": json.loads(row["payload_json"]),
                               "location": location, "index": shard["name"],
                               "shard_id": str(shard.get("shard_id", "default")),
                               "job": shard.get("producer", {}).get("job")}
            return

        remaining = limit
        for tp_clause in (f"NOT {_THIRD_PARTY_SQL_EXPR}", _THIRD_PARTY_SQL_EXPR):
            clauses = [*base_clauses, tp_clause]
            sql = base_select + " WHERE " + " AND ".join(clauses) + " ORDER BY e.identity LIMIT ?"
            for shard in sorted_shards:
                if remaining <= 0:
                    return
                with closing(self._open_shard(shard)) as database:
                    for row in database.execute(sql, [*base_params, remaining]):
                        location = None if row["path"] is None else {name: row[name] for name in _LOCATION}
                        yield {"identity": row["identity"], "kind": row["kind"], "native_id": row["native_id"],
                               "name": row["name"], "text": row["text"], "payload": json.loads(row["payload_json"]),
                               "location": location, "index": shard["name"],
                               "shard_id": str(shard.get("shard_id", "default")),
                               "job": shard.get("producer", {}).get("job")}
                        remaining -= 1
                        if remaining <= 0:
                            return

    def names(self, shard: Mapping[str, Any], identities: Iterable[str]) -> Iterator[dict[str, Any]]:
        """The name and place of the given entities, for those the shard holds."""
        wanted = sorted(set(identities))
        with closing(self._open_shard(shard)) as database:
            for start in range(0, len(wanted), _NAMES_AT_ONCE):
                batch = wanted[start:start + _NAMES_AT_ONCE]
                for row in database.execute(
                        "SELECT e.identity, e.name, l.path, l.start_line, l.end_line FROM entities e "
                        "LEFT JOIN locations l ON l.entity_id = e.identity "
                        f"WHERE e.identity IN ({','.join('?' for _ in batch)})", batch):
                    yield dict(row)

    def syntax_nodes(self, shard: Mapping[str, Any], lines: Mapping[str, Iterable[int]],
                     spans: Mapping[str, Iterable[tuple[int, int]]]) -> Iterator[list[Any]]:
        """Yield the syntax nodes of one shard, by identity, on a start line or byte span asked for per file.

        A node is ``[identity, type, named, path, file_sha256, start_byte, end_byte, start_line, end_line,
        start_column, end_column]``. SQLite compares every location; only the matches are handed to Python.
        """
        with closing(self._open_shard(shard)) as database:
            paths = [row[0] for row in database.execute("SELECT DISTINCT path FROM locations")]
            wanted = [json.dumps([[path, sorted(keys[path])] for path in paths if path in keys])
                      for keys in (lines, spans)]
            if wanted == ["[]", "[]"]:
                return
            last, nodes = "", [[]] * _SYNTAX_NODES_PAGE
            while len(nodes) == _SYNTAX_NODES_PAGE:
                nodes = json.loads(database.execute(
                    _SYNTAX_NODES_SQL, (last, *wanted, _SYNTAX_NODES_PAGE)).fetchone()[0])
                yield from nodes
                last = nodes[-1][0] if nodes else last

    def relations(self, shards: Iterable[Mapping[str, Any]], *, kinds: Sequence[str] = ()) -> Iterator[dict[str, Any]]:
        for shard in sorted(shards, key=shard_key):
            sql = "SELECT relation_id, kind, source_id, target_id, exact, confidence, ambiguity, payload_json FROM relations"
            parameters: list[Any] = []
            if kinds:
                sql += " WHERE kind IN (" + ",".join("?" for _ in kinds) + ")"
                parameters.extend(kinds)
            with closing(self._open_shard(shard)) as database:
                for row in database.execute(sql + " ORDER BY relation_id", parameters):
                    yield {"kind": row["kind"], "source_id": row["source_id"], "target_id": row["target_id"],
                           "exact": bool(row["exact"]), "confidence": float(row["confidence"]),
                           "ambiguity": row["ambiguity"], "payload": json.loads(row["payload_json"]),
                           "index": shard["name"], "shard_id": str(shard.get("shard_id", "default"))}

    def coverage(self, shards: Iterable[Mapping[str, Any]]) -> list[dict[str, Any]]:
        rows: list[dict[str, Any]] = []
        for shard in sorted(shards, key=shard_key):
            with closing(self._open_shard(shard)) as database:
                rows.extend({"index": shard["name"], "shard_id": str(shard.get("shard_id", "default")),
                             "area": row["area"], "status": row["status"], "gap": row["gap"]}
                            for row in database.execute("SELECT area, status, gap FROM coverage ORDER BY area, status, gap"))
        return rows

    def entity_count(self, shard: Mapping[str, Any]) -> int:
        with closing(self._open_shard(shard)) as database:
            return int(database.execute("SELECT COUNT(*) FROM entities").fetchone()[0])

    def entity_ids(self) -> set[str]:
        found: set[str] = set()
        for shard in self.shards:
            with closing(self._open_shard(shard)) as database:
                found.update(str(row[0]) for row in database.execute("SELECT identity FROM entities"))
        return found
