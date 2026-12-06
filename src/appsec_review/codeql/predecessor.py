"""Explicit DB-only re-admission from an operator-authorized first-party run."""
from __future__ import annotations

from collections.abc import Sequence
import hashlib
import json
import os
from pathlib import Path
import re
import stat
from tempfile import TemporaryDirectory
import time
from typing import Any, Mapping

from appsec_review.indexing.store import accepted_handoff
from appsec_review.interchange import decode_handoff
from appsec_review.jobs.artifacts import (
    CODEQL_DATABASE,
    CODEQL_PLAN_AND_SUMMARY,
    CODEQL_PREDECESSOR_IMPORT,
)
from appsec_review.observability.spans import count_work, operation_span
from appsec_review.runtime.artifacts import (
    ATTEMPT_DIR_RE,
    INSTANCE_STATUS_SCHEMA,
    completed_instances,
    resolve_artifact_inputs,
)
from appsec_review.runtime.resources import Reservation, ResourceAdmission
from appsec_review.storage import atomic_json, bounded_file_lock, canonical_json, file_sha256
from appsec_review.storage.shared import reference, safe_path


SCHEMA = "appsec-review/codeql-predecessor-import/1"
JOB = "job_codeql_analysis"


def locate_predecessor_databases(
    source: Path,
    scope_ids: Sequence[str] | None = None,
) -> dict[str, Path]:
    """Locate ``CODEQL_DATABASE`` directory clumps under ``jobs/job_codeql_analysis/<instance>/current/out/codeql_database``."""
    source = Path(source).resolve()
    resolved = (
        resolve_artifact_inputs(source, CODEQL_DATABASE)
        if completed_instances(source, CODEQL_DATABASE.job)
        else []
    )
    wanted = set(scope_ids) if scope_ids is not None else None
    found: dict[str, Path] = {}
    for item in resolved:
        base = item.path
        if not base.is_dir():
            continue
        if wanted is not None:
            for scope_id in sorted(wanted):
                candidates = (
                    base / scope_id / "database",
                    base / scope_id,
                    *((base / "database", base) if item.instance == scope_id or len(wanted) == 1 else ()),
                )
                for candidate in candidates:
                    if candidate.is_dir() and not candidate.is_symlink() and (
                        (candidate / "codeql-database.yml").is_file()
                        or scope_id in (candidate.name, candidate.parent.name, item.instance)
                    ):
                        found.setdefault(scope_id, candidate)
                        break
        elif (base / "codeql-database.yml").is_file():
            found.setdefault(item.instance, base)
        else:
            for child in sorted(base.iterdir(), key=lambda p: p.name):
                if child.is_symlink() or not child.is_dir():
                    continue
                db_dir = child / "database" if (child / "database").is_dir() else child
                if not db_dir.is_symlink():
                    found.setdefault(child.name, db_dir)
    return found


class _Reader:
    def __init__(self, selection):
        self.remaining = selection.metadata_bytes_limit
        self.deadline = time.monotonic() + selection.timeout_seconds
        self.nodes = 0
        self.node_limit = selection.max_files * 4

    def check(self) -> None:
        if time.monotonic() >= self.deadline:
            raise TimeoutError("predecessor database re-admission deadline exceeded")

    def seconds_left(self) -> float:
        self.check()
        return max(0, self.deadline - time.monotonic())

    def node(self) -> None:
        self.check()
        self.nodes += 1
        if self.nodes > self.node_limit:
            raise ValueError("predecessor enumeration exceeds its configured bound")

    def document(self, root: Path, relative: str, expected: str | None = None):
        self.check()
        path = safe_path(root, relative)
        if not path.is_file():
            raise ValueError("predecessor metadata is not a regular file")
        with path.open("rb") as stream:
            payload = stream.read(self.remaining + 1)
        if len(payload) > self.remaining:
            raise ValueError("predecessor metadata exceeds its aggregate byte bound")
        self.remaining -= len(payload)
        digest = hashlib.sha256(payload).hexdigest()
        count_work("target_hash_objects")
        count_work("target_hash_bytes", len(payload))
        if expected is not None and digest != expected:
            raise ValueError("predecessor metadata identity changed")
        document = json.loads(payload)
        if not isinstance(document, dict):
            raise ValueError("predecessor metadata must be an object")
        return document, digest

    def payload(self, path: Path, limit: int, destination: Path | None = None) -> str:
        from contextlib import nullcontext
        digest, size = hashlib.sha256(), 0
        with path.open("rb") as source, (
                destination.open("xb") if destination is not None else nullcontext()) as output:
            while True:
                self.check()
                chunk = source.read(min(1024 * 1024, limit - size + 1))
                if not chunk:
                    break
                size += len(chunk)
                if size > limit:
                    raise ValueError("predecessor database payload exceeds its byte bound")
                digest.update(chunk)
                if output is not None:
                    output.write(chunk)
        count_work("target_hash_objects")
        count_work("target_hash_bytes", size)
        if destination is not None:
            count_work("copy_objects")
            count_work("copy_bytes", size)
        return digest.hexdigest()


def _private_store(root: Path) -> None:
    if os.name != "posix" or root.is_symlink() or not root.is_dir():
        raise ValueError("predecessor import requires a private POSIX run store")
    metadata = root.stat()
    if metadata.st_uid != os.getuid() or metadata.st_mode & 0o022:
        raise ValueError("predecessor run store is not operator-owned private custody")


def _scan_database_clump(
    reader: _Reader,
    source: Path,
    database: Path,
    *,
    file_limit: int,
    bytes_limit: int,
) -> tuple[dict[str, Any], tuple[str, ...]]:
    files: dict[str, str] = {}
    directories: list[str] = []
    total = 0

    def visit(directory: Path, depth: int = 0) -> None:
        nonlocal total
        if depth > 128:
            raise ValueError("predecessor database directory nesting exceeds its bound")
        with os.scandir(directory) as entries:
            for entry in entries:
                reader.node()
                if entry.is_symlink():
                    raise ValueError("predecessor database contains a symlink")
                path = safe_path(source, Path(entry.path).relative_to(source).as_posix())
                if entry.is_dir(follow_symlinks=False):
                    relative = path.relative_to(database).as_posix()
                    reader.remaining -= len(relative.encode("utf-8")) + 64
                    if reader.remaining < 0:
                        raise ValueError("predecessor directory metadata exceeds its aggregate byte bound")
                    directories.append(relative)
                    visit(path, depth + 1)
                elif entry.is_file(follow_symlinks=False):
                    relative = path.relative_to(database).as_posix()
                    if len(files) + 1 > file_limit:
                        raise ValueError("predecessor database declaration exceeds its file bound")
                    size = path.stat().st_size
                    total += size
                    if total > bytes_limit:
                        raise ValueError("predecessor database exceeds its byte bound")
                    files[relative] = reader.payload(path, size)
                else:
                    raise ValueError("predecessor database contains a non-regular object")

    visit(database)
    if not files:
        raise ValueError("predecessor database declaration exceeds its file bound")
    manifest = {
        "schema": "appsec-review/codeql-database-manifest/1",
        "files": files,
        "file_count": len(files),
        "size_bytes": total,
        "tree_sha256": hashlib.sha256(canonical_json(files)).hexdigest(),
    }
    return manifest, tuple(directories)


def _extract_database_records(result: Mapping[str, Any]) -> dict[str, Mapping[str, Any]]:
    databases: dict[str, Mapping[str, Any]] = {}
    candidates = list(result.get("databases", ())) if isinstance(result.get("databases"), list) else []
    outputs = result.get("outputs")
    if isinstance(outputs, Mapping):
        for output in outputs.values():
            if isinstance(output, Mapping) and isinstance(output.get("databases"), list):
                candidates.extend(output["databases"])
    for database in candidates:
        if not isinstance(database, Mapping):
            continue
        scope_id = (database.get("scope") or {}).get("scope_id") if isinstance(database.get("scope"), Mapping) else database.get("scope_id")
        if not isinstance(scope_id, str) or not scope_id:
            continue
        if scope_id in databases:
            raise ValueError("predecessor result repeats a database scope")
        databases[scope_id] = database
    return databases


def _immutable_instances(reader: _Reader, source: Path, selection) -> list[tuple[str, str, dict[str, Any], dict[str, Any], dict[str, Any]]] | None:
    jobs_dir = safe_path(source, f"jobs/{JOB}")
    if not jobs_dir.is_dir():
        return None
    synthesized = accepted_handoff(source, JOB)
    synthesized_match = synthesized is not None and synthesized.sha256 == selection.handoff_sha256
    found: list[tuple[str, str, dict[str, Any], dict[str, Any], dict[str, Any]]] = []
    matched: list[tuple[str, str, dict[str, Any], dict[str, Any], dict[str, Any]]] = []
    with os.scandir(jobs_dir) as entries:
        for inst_entry in sorted(entries, key=lambda e: e.name):
            reader.node()
            if inst_entry.is_symlink() or not inst_entry.is_dir(follow_symlinks=False):
                continue
            current_link = Path(inst_entry.path) / "current"
            if not current_link.is_symlink():
                continue
            target = os.readlink(current_link)
            if not ATTEMPT_DIR_RE.fullmatch(target):
                raise ValueError("predecessor handoff is not an accepted CodeQL attempt")
            attempt_rel = f"jobs/{JOB}/{inst_entry.name}/{target}"
            status_doc, status_sha = reader.document(source, f"{attempt_rel}/status.json")
            if (status_doc.get("schema") != INSTANCE_STATUS_SCHEMA
                    or status_doc.get("run_id") != source.name
                    or status_doc.get("job_id") != JOB
                    or status_doc.get("instance") != inst_entry.name
                    or status_doc.get("attempt_id") != target
                    or status_doc.get("terminal_status") not in {"SUCCEEDED", "COMPLETED_WITH_GAPS"}):
                continue
            claim_doc, _ = reader.document(source, f"{attempt_rel}/claim.json")
            result_path = safe_path(source, f"{attempt_rel}/result.json")
            result_doc, result_sha = (
                reader.document(source, f"{attempt_rel}/result.json")
                if result_path.is_file()
                else ({}, "")
            )
            item = (inst_entry.name, attempt_rel, status_doc, claim_doc, result_doc)
            found.append(item)
            if selection.handoff_sha256 in {status_sha, result_sha}:
                matched.append(item)
    if matched:
        if len(matched) != 1:
            raise ValueError("predecessor selection requires exactly one matching accepted handoff")
        count_work("handoff_validations")
        return matched
    if synthesized_match and found:
        count_work("handoff_validations")
        return found
    raise ValueError("predecessor selection requires exactly one matching accepted handoff")


def _handoff(reader: _Reader, source: Path, selection):
    attempts = safe_path(source, f"data/jobs/{JOB}/attempts")
    matches = []
    with os.scandir(attempts) as entries:
        for entry in entries:
            reader.node()
            if not re.fullmatch(r"attempt_[0-9]{4}", entry.name):
                continue
            relative = f"data/jobs/{JOB}/attempts/{entry.name}/handoff.json"
            path = safe_path(source, relative)
            if not path.is_file():
                continue
            value, digest = reader.document(source, relative)
            if digest == selection.handoff_sha256:
                matches.append((value, relative))
    if len(matches) != 1:
        raise ValueError("predecessor selection requires exactly one matching accepted handoff")
    handoff, path = matches[0]
    count_work("handoff_validations")
    handoff = decode_handoff(handoff, run_id=source.name, job_id=JOB)
    if path != f"data/jobs/{JOB}/attempts/{handoff.get('attempt_id')}/handoff.json":
        raise ValueError("predecessor handoff is not an accepted CodeQL attempt")
    references = handoff.get("artifacts")
    if (not isinstance(references, list) or any(
            not isinstance(item, dict) or not isinstance(item.get("path"), str)
            or not isinstance(item.get("sha256"), str)
            or not re.fullmatch(r"[0-9a-f]{64}", item["sha256"]) for item in references)):
        raise ValueError("predecessor handoff artifact references are malformed")
    artifacts = {item["path"]: item for item in references}
    if len(artifacts) != len(references):
        raise ValueError("predecessor handoff repeats artifact identities")
    return handoff, artifacts


def _tree(reader: _Reader, source: Path, database: Path, manifest: Mapping[str, Any],
          *, file_limit: int, bytes_limit: int):
    if manifest.get("schema") != "appsec-review/codeql-database-manifest/1":
        raise ValueError("predecessor database declaration is unsupported")
    declared = manifest.get("files")
    if not isinstance(declared, dict) or not declared or len(declared) > file_limit:
        raise ValueError("predecessor database declaration exceeds its file bound")
    files, directories, total = {}, [], 0

    def visit(directory, depth=0):
        nonlocal total
        if depth > 128:
            raise ValueError("predecessor database directory nesting exceeds its bound")
        with os.scandir(directory) as entries:
            for entry in entries:
                reader.node()
                if entry.is_symlink():
                    raise ValueError("predecessor database contains a symlink")
                path = safe_path(source, Path(entry.path).relative_to(source).as_posix())
                if entry.is_dir(follow_symlinks=False):
                    relative = path.relative_to(database).as_posix()
                    reader.remaining -= len(relative.encode("utf-8")) + 64
                    if reader.remaining < 0:
                        raise ValueError("predecessor directory metadata exceeds its aggregate byte bound")
                    directories.append(relative)
                    visit(path, depth + 1)
                elif entry.is_file(follow_symlinks=False):
                    relative = path.relative_to(database).as_posix()
                    if relative not in declared:
                        raise ValueError("predecessor database contains an undeclared file")
                    size = path.stat().st_size
                    total += size
                    if total > bytes_limit:
                        raise ValueError("predecessor database exceeds its byte bound")
                    digest = reader.payload(path, size)
                    if digest != declared[relative]:
                        raise ValueError("predecessor database content changed")
                    files[relative] = digest
                else:
                    raise ValueError("predecessor database contains a non-regular object")
    visit(database)
    actual = {"schema": manifest["schema"], "files": files, "file_count": len(files), "size_bytes": total,
              "tree_sha256": hashlib.sha256(canonical_json(files)).hexdigest()}
    if actual != manifest:
        raise ValueError("predecessor database differs from its accepted declaration")
    return tuple(directories)


def import_databases(context, expected: Mapping[str, str], *, checkpoint_schema: str,
                     file_limit: int, bytes_limit: int) -> Mapping[str, Any] | None:
    selection = context.review_policy.predecessor_databases
    if selection is None:
        return None
    reader = _Reader(selection)
    lock = safe_path(context.run_root, "data/codeql/predecessor-import.lock")
    with bounded_file_lock(lock, reader.seconds_left()):
        return _import_databases(context, expected, checkpoint_schema=checkpoint_schema,
                                 file_limit=file_limit, bytes_limit=bytes_limit, reader=reader)


def _import_databases(context, expected: Mapping[str, str], *, checkpoint_schema: str,
                      file_limit: int, bytes_limit: int, reader: _Reader) -> Mapping[str, Any] | None:
    policy, destination = context.review_policy, context.run_root
    selection, authority = policy.predecessor_databases, policy.store_authorization
    if selection is None:
        return None
    if authority is None or policy.project_id not in policy.approved_first_party_projects:
        raise ValueError("predecessor import lacks operator first-party store authorization")
    store = Path(authority.runs_root)
    if store.resolve() != destination.parent.resolve() or selection.run_id == destination.name:
        raise ValueError("predecessor import crosses its authorized store or selects the current run")
    _private_store(store)
    source = safe_path(store, selection.run_id)
    _private_store(source)
    if not set(selection.scope_ids) <= expected.keys():
        raise ValueError("predecessor selection contains scopes outside the current accepted plan")
    budget = policy.resources
    with ResourceAdmission(context.metadata_root, budget).reserve(
            Reservation(1, budget.staging_memory_mb), events=context.events, action="codeql.predecessor_import",
            timeout_seconds=reader.seconds_left()) as lease, \
            operation_span(context.events, "codeql.predecessor_import", resource_lease_id=lease):
        from appsec_review.runtime.configuration import configuration_snapshot
        immutable = _immutable_instances(reader, source, selection)
        if immutable is not None:
            first_status = immutable[0][2]
            original_snapshot = configuration_snapshot(source, first_status["resolved_config_sha256"])
            original, original_sha = reader.document(
                source, (original_snapshot.directory / "resolved.json").relative_to(source).as_posix(),
                original_snapshot.sha256)
            original_policy = original.get("review_policy", {})
            if (original_policy.get("mode") != policy.mode.value
                    or original_policy.get("project_id") != policy.project_id
                    or policy.project_id not in original_policy.get("approved_first_party_projects", [])
                    or original_policy.get("store_authorization") != authority.view()):
                raise ValueError("predecessor project, tenant, assurance or target binding differs")
            databases: dict[str, tuple[str, str, Mapping[str, Any]]] = {}
            for inst_name, attempt_rel, status_doc, claim_doc, result_doc in immutable:
                if status_doc.get("source_fingerprint") != context.source_fingerprint:
                    raise ValueError("predecessor project, tenant, assurance or target binding differs")
                if (claim_doc.get("run_id") != source.name or claim_doc.get("job_id") != JOB
                        or claim_doc.get("attempt_id") != status_doc["attempt_id"]
                        or claim_doc.get("attempt_path") != attempt_rel
                        or claim_doc.get("source_fingerprint") != context.source_fingerprint
                        or claim_doc.get("resolved_config_sha256") != original_sha
                        or ("review_policy" in claim_doc and claim_doc.get("review_policy") != original_policy)):
                    raise ValueError("predecessor original claim is not bound to its configuration and attempt")
                records = _extract_database_records(result_doc)
                if not records:
                    summary_dir = safe_path(source, f"{attempt_rel}/out/{CODEQL_PLAN_AND_SUMMARY.name}")
                    if summary_dir.is_dir():
                        for item in sorted(summary_dir.glob("*.json")):
                            if item.is_file():
                                summary_doc, _ = reader.document(source, item.relative_to(source).as_posix())
                                records.update(_extract_database_records(summary_doc))
                for scope_id, db_entry in records.items():
                    if scope_id in databases:
                        raise ValueError("predecessor result repeats a database scope")
                    databases[scope_id] = (inst_name, attempt_rel, db_entry)
            discovered_clumps = locate_predecessor_databases(source, selection.scope_ids)
            selected, directories, total_files, total_bytes = [], {}, 0, 0
            for scope_id in selection.scope_ids:
                matched_scope = databases.get(scope_id)
                if matched_scope is None:
                    raise ValueError("predecessor selected database is missing, failed or materially incompatible")
                _inst_name, attempt_rel, value = matched_scope
                if (value.get("terminal_status") != "SUCCEEDED"
                        or value.get("database_identity") != expected[scope_id]):
                    raise ValueError("predecessor selected database is missing, failed or materially incompatible")
                clump = discovered_clumps.get(scope_id)
                ref = value.get("database_manifest")
                if clump is not None:
                    database = safe_path(source, clump.relative_to(source).as_posix())
                    manifest, dirs = _scan_database_clump(
                        reader,
                        source,
                        database,
                        file_limit=min(file_limit, selection.max_files - total_files),
                        bytes_limit=min(bytes_limit, selection.max_bytes - total_bytes),
                    )
                    if value.get("database_tree_sha256") and value.get("database_tree_sha256") != manifest["tree_sha256"]:
                        raise ValueError("predecessor database tree identity differs from its declaration")
                    directories[scope_id] = dirs
                    source_ref = ref if isinstance(ref, dict) else {
                        "path": database.relative_to(source).as_posix(),
                        "tree_sha256": manifest["tree_sha256"],
                    }
                elif isinstance(ref, Mapping) and isinstance(ref.get("path"), str) and isinstance(ref.get("sha256"), str):
                    relative = ref["path"]
                    if not relative.startswith((f"{attempt_rel}/", f"data/codeql/attempts/{Path(attempt_rel).name}/", "data/codeql/scopes/")):
                        raise ValueError("predecessor database is outside its accepted attempt")
                    manifest, _ = reader.document(source, relative, ref["sha256"])
                    if value.get("database_tree_sha256") != manifest.get("tree_sha256"):
                        raise ValueError("predecessor database tree identity differs from its declaration")
                    for key, limit in (("file_count", min(file_limit, selection.max_files - total_files)),
                                       ("size_bytes", min(bytes_limit, selection.max_bytes - total_bytes))):
                        if type(manifest.get(key)) is not int or not 0 <= manifest[key] <= limit:
                            raise ValueError("predecessor selection exceeds its aggregate import bounds")
                    database = safe_path(source, str(Path(relative).parent / "database"))
                    directories[scope_id] = _tree(
                        reader, source, database, manifest, file_limit=file_limit, bytes_limit=bytes_limit)
                    source_ref = dict(ref)
                else:
                    raise ValueError("predecessor database is outside its accepted attempt")
                total_files += manifest["file_count"]
                total_bytes += manifest["size_bytes"]
                if total_files > selection.max_files or total_bytes > selection.max_bytes:
                    raise ValueError("predecessor selection exceeds its aggregate import bounds")
                selected.append((scope_id, database, manifest, source_ref))
        else:
            handoff, artifacts = _handoff(reader, source, selection)
            original_snapshot = configuration_snapshot(source, handoff["resolved_config_sha256"])
            original, original_sha = reader.document(
                source, (original_snapshot.directory / "resolved.json").relative_to(source).as_posix(),
                original_snapshot.sha256)
            original_policy = original.get("review_policy", {})
            if (original_policy.get("mode") != policy.mode.value
                    or original_policy.get("project_id") != policy.project_id
                    or policy.project_id not in original_policy.get("approved_first_party_projects", [])
                    or original_policy.get("store_authorization") != authority.view()
                    or handoff.get("source_fingerprint") != context.source_fingerprint):
                raise ValueError("predecessor project, tenant, assurance or target binding differs")
            claim_path = f"data/jobs/{JOB}/attempts/{handoff['attempt_id']}/claim.json"
            if claim_path not in artifacts:
                raise ValueError("predecessor handoff lacks its original claim")
            claim, _ = reader.document(source, claim_path, artifacts[claim_path]["sha256"])
            if (claim.get("run_id") != source.name or claim.get("job_id") != JOB
                    or claim.get("attempt_id") != handoff["attempt_id"]
                    or claim.get("attempt_path") != str(Path(claim_path).parent.as_posix())
                    or claim.get("source_fingerprint") != context.source_fingerprint
                    or claim.get("resolved_config_sha256") != original_sha
                    or claim.get("review_policy") != original_policy):
                raise ValueError("predecessor original claim is not bound to its configuration and attempt")
            result_path = handoff["resolving_paths"]["result"]
            if (result_path != f"data/jobs/{JOB}/attempts/{handoff['attempt_id']}/result.json"
                    or result_path not in artifacts):
                raise ValueError("predecessor handoff lacks its accepted result")
            result, _ = reader.document(source, result_path, artifacts[result_path]["sha256"])
            legacy_dbs = _extract_database_records(result)
            selected, directories, total_files, total_bytes = [], {}, 0, 0
            for scope_id in selection.scope_ids:
                value = legacy_dbs.get(scope_id)
                if (value is None or value.get("terminal_status") != "SUCCEEDED"
                        or value.get("database_identity") != expected[scope_id]):
                    raise ValueError("predecessor selected database is missing, failed or materially incompatible")
                ref = value.get("database_manifest")
                relative = ref.get("path") if isinstance(ref, dict) else None
                allowed = (f"data/codeql/scopes/{scope_id}/database-manifest.json",
                           f"data/codeql/attempts/{handoff['attempt_id']}/scopes/{scope_id}/database-manifest.json")
                if relative not in allowed:
                    raise ValueError("predecessor database is outside its accepted attempt")
                if (not isinstance(ref, dict) or ref.get("path") != relative or artifacts.get(relative) != ref):
                    raise ValueError("predecessor database declaration is not bound to its handoff")
                manifest, _ = reader.document(source, relative, ref["sha256"])
                if value.get("database_tree_sha256") != manifest.get("tree_sha256"):
                    raise ValueError("predecessor database tree identity differs from its declaration")
                for key, limit in (("file_count", min(file_limit, selection.max_files - total_files)),
                                   ("size_bytes", min(bytes_limit, selection.max_bytes - total_bytes))):
                    if type(manifest.get(key)) is not int or not 0 <= manifest[key] <= limit:
                        raise ValueError("predecessor selection exceeds its aggregate import bounds")
                database = safe_path(source, str(Path(relative).parent / "database"))
                directories[scope_id] = _tree(
                    reader, source, database, manifest, file_limit=file_limit, bytes_limit=bytes_limit)
                total_files += manifest["file_count"]
                total_bytes += manifest["size_bytes"]
                if total_files > selection.max_files or total_bytes > selection.max_bytes:
                    raise ValueError("predecessor selection exceeds its aggregate import bounds")
                selected.append((scope_id, database, manifest, ref))
        current_claim, _ = reader.document(
            destination, (context.attempt_root / "claim.json").relative_to(destination).as_posix())
        if (current_claim.get("run_id") != destination.name or current_claim.get("job_id") != JOB
                or current_claim.get("attempt_id") != context.attempt_id
                or current_claim.get("source_fingerprint") != context.source_fingerprint
                or ("review_policy" in current_claim and current_claim.get("review_policy") != policy.view())):
            raise ValueError("predecessor destination claim binding differs")
        snapshot = configuration_snapshot(destination, current_claim["resolved_config_sha256"])
        current, current_sha = reader.document(
            destination, (snapshot.directory / "resolved.json").relative_to(destination).as_posix(), snapshot.sha256)
        if current.get("review_policy") != policy.view():
            raise ValueError("predecessor selection differs from the current frozen configuration")
        root = safe_path(destination, f"data/codeql/attempts/{context.attempt_id}")
        root.mkdir(parents=True, exist_ok=True)
        with TemporaryDirectory(prefix=".predecessor-", dir=root) as temporary:
            staged = Path(temporary)
            for scope_id, database, manifest, _ in selected:
                pending = staged / scope_id / "database"
                pending.mkdir(parents=True)
                for relative in directories[scope_id]:
                    reader.check()
                    safe_path(staged, f"{scope_id}/database/{relative}").mkdir(parents=True, exist_ok=True)
                for relative, digest in sorted(manifest["files"].items()):
                    reader.check()
                    source_file = safe_path(source, (database / relative).relative_to(source).as_posix())
                    output = safe_path(staged, f"{scope_id}/database/{relative}")
                    output.parent.mkdir(parents=True, exist_ok=True)
                    if reader.payload(source_file, manifest["size_bytes"], output) != digest:
                        raise ValueError("predecessor database changed during detached copy")
                    output.chmod(stat.S_IMODE(output.stat().st_mode) & ~0o222)
            provenance = {
                "schema": SCHEMA, "source_run_id": source.name, "destination_run_id": destination.name,
                "source_handoff_sha256": selection.handoff_sha256, "source_config_sha256": original_sha,
                "destination_config_sha256": current_sha, "store_authorization": authority.view(),
                "project_id": policy.project_id, "assurance_mode": policy.mode.value,
                "target_snapshot": context.source_fingerprint, "file_count": total_files, "bytes": total_bytes,
                "databases": [{"scope_id": scope_id, "database_identity": expected[scope_id],
                               "source_manifest": ref, "tree_sha256": manifest["tree_sha256"]}
                              for scope_id, _, manifest, ref in selected],
            }
            # Check all destinations before replacing any selected database.
            for scope_id, _, manifest, _ in selected:
                reader.check()
                target = safe_path(destination, f"data/codeql/attempts/{context.attempt_id}/scopes/{scope_id}")
                if (target / "database").exists():
                    _tree(reader, destination, target / "database", manifest,
                          file_limit=file_limit, bytes_limit=bytes_limit)
            produces = tuple(getattr(context, "produces", ()) or ())
            for scope_id, _, manifest, _ in selected:
                reader.check()
                target = safe_path(destination, f"data/codeql/attempts/{context.attempt_id}/scopes/{scope_id}")
                target.mkdir(parents=True, exist_ok=True)
                if (target / "database").exists():
                    os.replace(target / "database", staged / scope_id / "previous-database")
                try:
                    os.replace(staged / scope_id / "database", target / "database")
                except BaseException:
                    previous = staged / scope_id / "previous-database"
                    if previous.exists():
                        os.replace(previous, target / "database")
                    raise
                atomic_json(target / "database-manifest.json", manifest)
                if CODEQL_DATABASE in produces and hasattr(context, "output_dir"):
                    out_db = context.output_dir(CODEQL_DATABASE) / scope_id
                    if not out_db.exists():
                        for rel_dir in directories[scope_id]:
                            (out_db / rel_dir).mkdir(parents=True, exist_ok=True)
                        for rel_file in sorted(manifest["files"]):
                            src_f = target / "database" / rel_file
                            dst_f = out_db / rel_file
                            dst_f.parent.mkdir(parents=True, exist_ok=True)
                            try:
                                os.link(src_f, dst_f)
                            except OSError:
                                pass
            if CODEQL_PREDECESSOR_IMPORT in produces and hasattr(context, "write_json"):
                receipt_path = context.write_json(CODEQL_PREDECESSOR_IMPORT, "predecessor-import.json", provenance)
                atomic_json(root / "predecessor-import.json", provenance)
            else:
                receipt_path = root / "predecessor-import.json"
                atomic_json(receipt_path, provenance)
            receipt = reference(destination, receipt_path)
            for scope_id, _, _, _ in selected:
                target = root / "scopes" / scope_id
                atomic_json(target / "database-checkpoint.json", {
                    "schema": checkpoint_schema, "identity": expected[scope_id], "terminal_status": "SUCCEEDED",
                    "manifest_sha256": file_sha256(target / "database-manifest.json"), "predecessor_import": receipt,
                })
            reader.check()
        return receipt
