from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

from appsec_review.storage import atomic_json, canonical_json, file_sha256, refuse_archived
from appsec_review.storage.whole_file import read_file_bytes, read_file_text


INDEX_SCHEMA = "appsec-review/owasp-index-shard/1"
MANIFEST_SCHEMA = "appsec-review/owasp-index-manifest/1"
FAMILIES = {
    "standards", "component-classification", "applicability", "validation-work",
    "control-result", "finding-package",
}


def _safe(value: str) -> str:
    """Return a filesystem-safe storage key without changing the logical shard identity."""
    if (not value or len(value.encode("utf-8")) > 512 or any(
            ord(character) < 32 or character in "/\\" for character in value)):
        raise ValueError("index shard identity is invalid")
    allowed = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-"
    if all(character in allowed for character in value):
        return value
    return "id-" + hashlib.sha256(value.encode("utf-8")).hexdigest()


def _fingerprint(value: Any) -> str:
    return hashlib.sha256(canonical_json(value)).hexdigest()


def _attempt_segment(attempt_id: str | None) -> str | None:
    if isinstance(attempt_id, str) and attempt_id and attempt_id != "-":
        return attempt_id
    from appsec_review.storage.shared import current as _current_shared
    active = _current_shared()
    return active.attempt_id if active is not None else None


def publish_shard(run_root: Path, *, family: str, shard_id: str,
                  records: Sequence[Mapping[str, Any]], fingerprint_inputs: Mapping[str, Any],
                  gaps: Sequence[str] = (), attempt_id: str | None = None) -> dict[str, Any]:
    if family not in FAMILIES:
        raise ValueError(f"unknown OWASP index family: {family}")
    logical_shard_id = str(shard_id)
    storage_key = _safe(logical_shard_id)
    deduped_gaps = list(dict.fromkeys(str(gap) for gap in gaps))
    document = {
        "schema": INDEX_SCHEMA, "family": family, "shard_id": logical_shard_id,
        "records": [dict(item) for item in records],
        "gaps": deduped_gaps,
    }
    document["records_sha256"] = _fingerprint(document["records"])
    fingerprint = _fingerprint({**document, "inputs": fingerprint_inputs})
    document["fingerprint"] = fingerprint
    seg = _attempt_segment(attempt_id)
    relative = (
        Path("data") / "indexes" / "owasp" / family / seg / storage_key / f"{fingerprint}.json"
        if seg is not None
        else Path("data") / "indexes" / "owasp" / family / storage_key / f"{fingerprint}.json"
    )
    path = Path(run_root) / relative
    from appsec_review.storage.shared import publish_named, safe_path
    safe_path(Path(run_root), path.relative_to(run_root).as_posix())
    if path.exists() and read_file_bytes(path) != canonical_json(document):
        raise ValueError("immutable OWASP index shard conflicts with existing bytes")
    publish_named(Path(run_root), path, canonical_json(document), namespace="owasp-shard",
                  computation={"fingerprint": fingerprint, "inputs": fingerprint_inputs})
    return {"family": family, "shard_id": logical_shard_id, "schema": INDEX_SCHEMA,
            "fingerprint": fingerprint, "sha256": file_sha256(path),
            "path": relative.as_posix(), "record_count": len(records), "gaps": list(deduped_gaps)}


def publish_manifest(run_root: Path, *, run_id: str, shards: Sequence[Mapping[str, Any]],
                     accepted_upstream_manifest: Mapping[str, Any],
                     configuration_sha256: str, assessment_mode: str = "qualification",
                     assessment_bounds: Mapping[str, int] | None = None,
                     attempt_id: str | None = None) -> dict[str, Any]:
    if assessment_mode not in {"qualification", "assessment"}:
        raise ValueError("OWASP publication requires an explicit execution mode")
    identities = sorted((dict(value) for value in shards),
                        key=lambda value: (value["family"], value["shard_id"]))
    if len({(item["family"], item["shard_id"]) for item in identities}) != len(identities):
        raise ValueError("OWASP index manifest contains duplicate shard identities")
    manifest = {"schema": MANIFEST_SCHEMA, "run_id": run_id, "shards": identities,
                "assessment_mode": assessment_mode,
                "accepted_upstream_manifest": dict(accepted_upstream_manifest),
                "configuration_sha256": configuration_sha256}
    if assessment_bounds is not None:
        manifest["assessment_bounds"] = dict(assessment_bounds)
    manifest["fingerprint"] = _fingerprint(manifest)
    seg = _attempt_segment(attempt_id)
    relative = (
        Path("data") / "indexes" / "owasp" / "manifests" / seg / f"{manifest['fingerprint']}.json"
        if seg is not None
        else Path("data") / "indexes" / "owasp" / "manifests" / f"{manifest['fingerprint']}.json"
    )
    path = Path(run_root) / relative
    from appsec_review.storage.shared import publish_named
    publish_named(Path(run_root), path, canonical_json(manifest), namespace="owasp-shard",
                  computation={"fingerprint": manifest["fingerprint"]})
    pointer = Path(run_root) / "data" / "indexes" / "owasp" / "accepted.json"
    atomic_json(pointer, {"schema": "appsec-review/owasp-index-pointer/1",
                          "run_id": run_id, "manifest_path": relative.as_posix(),
                          "manifest_sha256": file_sha256(path),
                          "fingerprint": manifest["fingerprint"]})
    return {"path": relative.as_posix(), "sha256": file_sha256(path),
            "fingerprint": manifest["fingerprint"], "shard_count": len(identities)}


class WorkbenchIndex:
    """Bounded, run-isolated query over the accepted immutable OWASP shard manifest."""

    _FILTERS = {"standard", "version", "profile", "control", "component", "project",
                "evidence_mode", "validator", "batch", "disposition", "shard"}

    def __init__(self, runs_dir: Path, run_id: str, *, snapshot: Any = None):
        if not run_id or Path(run_id).name != run_id:
            raise ValueError("run id is invalid")
        self.runs_dir = Path(runs_dir).resolve()
        self.run_root = (self.runs_dir / run_id).resolve()
        if self.runs_dir not in self.run_root.parents or not self.run_root.is_dir():
            raise ValueError("run is unavailable")
        refuse_archived(self.run_root)
        from appsec_review.storage.shared import consume_named, safe_path
        from appsec_review.storage.validation import current_validation, validation_scope, verified_digest

        outer = current_validation(self.run_root)
        self._snapshot = (
            snapshot.copy()
            if snapshot is not None
            else (outer.snapshot.copy() if outer is not None and outer.snapshot is not None else None)
        )
        with validation_scope(self.run_root, snapshot=self._snapshot) as val:
            if self._snapshot is None and val.snapshot is not None:
                self._snapshot = val.snapshot.copy()
            pointer = json.loads((self.run_root / "data" / "indexes" / "owasp" / "accepted.json").read_text(
                encoding="utf-8"))
            if pointer.get("run_id") != run_id:
                raise ValueError("accepted OWASP index belongs to another run")
            manifest_path = safe_path(self.run_root, str(pointer.get("manifest_path", "")))
            expected_manifest_sha = str(pointer.get("manifest_sha256") or "")
            try:
                ok_sha = self.run_root in manifest_path.parents and bool(expected_manifest_sha) and (
                    verified_digest(self.run_root, manifest_path, expected_manifest_sha) == expected_manifest_sha
                )
            except ValueError:
                ok_sha = False
            if not ok_sha:
                raise ValueError("accepted OWASP index manifest cannot be resolved")
            self.manifest = json.loads(read_file_text(manifest_path))
            if self.manifest.get("schema") != MANIFEST_SCHEMA or self.manifest.get("run_id") != run_id:
                raise ValueError("accepted OWASP index manifest is invalid")
            consume_named(self.run_root, manifest_path, namespace="owasp-shard", expected_sha256=expected_manifest_sha)
        self.run_id = run_id

    @staticmethod
    def _value(record: Mapping[str, Any], key: str) -> Any:
        aliases = {
            "control": ("control_identity", "control_id", "id"),
            "component": ("component_id",), "project": ("project_id",),
            "validator": ("validator", "role"), "batch": ("batch_id",),
            "disposition": ("outcome", "status", "control_status"),
            "standard": ("standard", "family"), "version": ("version",),
            "profile": ("profile",), "evidence_mode": ("evidence_mode",),
        }
        for field in aliases.get(key, (key,)):
            if field in record:
                return record[field]
            assignment = record.get("assignment")
            if isinstance(assignment, Mapping) and field in assignment:
                return assignment[field]
        nested = record.get("component") if key in {"component", "project"} else record.get("control")
        fields = {"component": ("component_id",), "project": ("project_id",),
                  "control": ("identity", "id")}
        if isinstance(nested, Mapping):
            for field in fields.get(key, ()):
                if field in nested:
                    return nested[field]
        return None

    def query(self, *, family: str | None = None, limit: int = 50, cursor: str | None = None,
              **filters: str | None) -> dict[str, Any]:
        if family is not None and family not in FAMILIES:
            raise ValueError("unknown OWASP index family")
        unknown = set(filters) - self._FILTERS
        if unknown:
            raise ValueError(f"unknown OWASP query filters: {sorted(unknown)}")
        active = {key: value for key, value in filters.items() if value is not None}
        if any(not isinstance(value, str) or not value or len(value) > 4096 for value in active.values()):
            raise ValueError("OWASP query filters must be bounded strings")
        if not 1 <= limit <= 100:
            raise ValueError("OWASP query result limit exceeds bound")
        request = {"run_id": self.run_id, "family": family, "filters": active, "limit": limit}
        request_hash = _fingerprint(request)
        offset = 0
        if cursor:
            try:
                decoded = json.loads(base64.urlsafe_b64decode(cursor.encode() + b"===").decode())
            except Exception as exc:
                raise ValueError("OWASP query cursor is invalid") from exc
            if decoded.get("request_hash") != request_hash or type(decoded.get("offset")) is not int:
                raise ValueError("OWASP query cursor does not match the request")
            offset = decoded["offset"]
        found = []
        gaps = []
        from appsec_review.storage.shared import safe_path
        from appsec_review.storage.validation import validation_scope, verified_digest

        with validation_scope(self.run_root, snapshot=self._snapshot):
            for identity in self.manifest["shards"]:
                if family is not None and identity["family"] != family:
                    continue
                if "shard" in active and identity["shard_id"] != active["shard"]:
                    continue
                path = safe_path(self.run_root, identity["path"])
                try:
                    valid_shard = self.run_root in path.parents and (
                        verified_digest(self.run_root, path, str(identity["sha256"])) == identity["sha256"]
                    )
                except ValueError:
                    valid_shard = False
                if not valid_shard:
                    gaps.append(f"{identity['family']}/{identity['shard_id']}: shard resolution failed")
                    continue
                document = json.loads(read_file_text(path))
                from appsec_review.storage.shared import consume_named
                consume_named(self.run_root, path, namespace="owasp-shard")
                gaps.extend(f"{identity['family']}/{identity['shard_id']}: {gap}"
                            for gap in document.get("gaps", ()))
                for record in document["records"]:
                    if all(str(self._value(record, key)) == expected for key, expected in active.items()
                           if key != "shard"):
                        found.append({"run_id": self.run_id, "index_family": identity["family"],
                                      "shard_id": identity["shard_id"],
                                      "index_sha256": identity["sha256"], "record": record})
        found.sort(key=lambda item: (item["index_family"], item["shard_id"], _fingerprint(item["record"])))
        page = found[offset:offset + limit]
        next_cursor = None
        if offset + limit < len(found):
            next_cursor = base64.urlsafe_b64encode(canonical_json(
                {"request_hash": request_hash, "offset": offset + limit})).decode().rstrip("=")
        return {"schema": "appsec-review/owasp-query-response/1", "run_id": self.run_id,
                "assessment_mode": self.manifest.get("assessment_mode", "qualification"),
                "manifest_identity": {"fingerprint": self.manifest["fingerprint"]},
                "results": page, "pagination": {"limit": limit, "offset": offset,
                "next_cursor": next_cursor, "truncated": next_cursor is not None},
                "ambiguity": [], "coverage_gaps": sorted(set(gaps))}
