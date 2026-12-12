"""Hash-verified, read-only access to accepted handoffs and immutable index shards.

Everything here runs inside an indexing job, never during an inference-time retrieval call. Shard
content is producer data: it is read as rows and never interpreted as instructions.
"""

from __future__ import annotations

from collections.abc import Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import sqlite3
from typing import Any

from appsec_review.observability.spans import count_work
from appsec_review.retrieval.index import (
    MANIFEST_SCHEMA, IndexIdentity, IndexSelection, load_verified_manifest, open_selected_shard,
)
from appsec_review.retrieval.model import canonical_json
from appsec_review.storage import file_sha256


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

    resolved_run_root = Path(run_root).resolve()
    instances = completed_instances(resolved_run_root, job_id)
    if not instances:
        return None
    dir_artifact_names = {
        a.name for a in ARTIFACTS_BY_JOB.get(job_id, ()) if a.kind == "dir"
    }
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

    artifacts: list[dict[str, Any]] = []
    outputs: dict[str, dict[str, Any]] = {}
    statuses: list[str] = []
    first_result_rel = ""
    for inst, current_dir_raw, status in instances:
        current_dir = Path(current_dir_raw).resolve()
        statuses.append(str(status.get("terminal_status") or "SUCCEEDED"))
        result_path = current_dir / "result.json"
        if result_path.is_file():
            rel_res = result_path.relative_to(resolved_run_root).as_posix()
            if inst == primary_inst or not first_result_rel:
                first_result_rel = rel_res
            artifacts.append({
                "path": rel_res,
                "sha256": file_sha256(result_path),
                "size_bytes": result_path.stat().st_size,
            })
            try:
                res_doc = json.loads(result_path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                res_doc = None
            if isinstance(res_doc, Mapping):
                raw_outputs = res_doc.get("outputs")
                if isinstance(raw_outputs, Mapping):
                    for unit_key, unit_val in raw_outputs.items():
                        if isinstance(unit_val, Mapping):
                            prefix = "" if inst == "default" else f"{inst}."
                            outputs.setdefault(f"{prefix}{unit_key}", dict(unit_val))
        out_root = current_dir / "out"
        if out_root.is_dir():
            for artifact_dir in sorted(p for p in out_root.iterdir() if p.is_dir()):
                if artifact_dir.name in dir_artifact_names:
                    rel_dir = artifact_dir.relative_to(resolved_run_root).as_posix()
                    outputs[f"{inst}.{artifact_dir.name}"] = {
                        "directory": {"path": rel_dir, "kind": "dir"}
                    }
                    continue
                for file_path in sorted(f for f in artifact_dir.rglob("*") if f.is_file()):
                    rel = file_path.relative_to(resolved_run_root).as_posix()
                    sha = file_sha256(file_path)
                    ref = {"path": rel, "sha256": sha, "size_bytes": file_path.stat().st_size}
                    artifacts.append(ref)
                    key = f"{inst}.{artifact_dir.name}.{file_path.name}"
                    if file_path.suffix == ".json":
                        try:
                            raw_doc = json.loads(file_path.read_text(encoding="utf-8"))
                        except (OSError, ValueError):
                            raw_doc = None
                        if isinstance(raw_doc, Mapping) and raw_doc.get("schema") == MANIFEST_SCHEMA:
                            outputs[key] = {"index_manifest": ref}
                            if inst == "default":
                                outputs.setdefault("acceptance.publish_handoff", {"index_manifest": ref})
                            continue
                    outputs[key] = {"artifact": ref}

    known_paths = {str(item["path"]) for item in artifacts if isinstance(item.get("path"), str)}

    def _collect_output_refs(node: Any, *, allow_missing_file: bool = False) -> None:
        if isinstance(node, Mapping):
            raw_p = node.get("path")
            raw_sha = node.get("sha256")
            if isinstance(raw_p, str) and raw_p and isinstance(raw_sha, str) and len(raw_sha) == 64:
                if raw_p not in known_paths:
                    cand_file = (resolved_run_root / raw_p).resolve()
                    in_run = resolved_run_root in cand_file.parents and cand_file.is_file()
                    if in_run or allow_missing_file:
                        entry: dict[str, Any] = {"path": raw_p, "sha256": raw_sha}
                        if in_run:
                            entry["size_bytes"] = cand_file.stat().st_size
                        elif isinstance(node.get("size_bytes"), int):
                            entry["size_bytes"] = node["size_bytes"]
                        artifacts.append(entry)
                        known_paths.add(raw_p)
            for child in node.values():
                _collect_output_refs(child)
        elif isinstance(node, (list, tuple)):
            for child in node:
                _collect_output_refs(child)

    published_acceptance = outputs.get("acceptance.publish_handoff")
    raw_manifest = (
        published_acceptance.get("index_manifest")
        if isinstance(published_acceptance, Mapping)
        else None
    )
    if isinstance(raw_manifest, Mapping):
        _collect_output_refs(raw_manifest, allow_missing_file=True)
    _collect_output_refs(outputs)

    claim_doc: Mapping[str, Any] = {}
    claim_path = primary_dir / "claim.json"
    if claim_path.is_file():
        try:
            loaded_claim = json.loads(claim_path.read_text(encoding="utf-8"))
            if isinstance(loaded_claim, Mapping):
                claim_doc = loaded_claim
        except (OSError, ValueError):
            claim_doc = {}

    resolved_config_sha256 = str(primary_status.get("resolved_config_sha256") or "")
    if not resolved_config_sha256 and claim_doc.get("resolved_config_sha256"):
        resolved_config_sha256 = str(claim_doc["resolved_config_sha256"])
    if not resolved_config_sha256:
        cfg_manifest_path = resolved_run_root / "data" / "configuration" / "manifest.json"
        if cfg_manifest_path.is_file():
            try:
                cfg_doc = json.loads(cfg_manifest_path.read_text(encoding="utf-8"))
                if isinstance(cfg_doc, Mapping) and cfg_doc.get("resolved_sha256"):
                    resolved_config_sha256 = str(cfg_doc["resolved_sha256"])
            except (OSError, ValueError):
                pass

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
    raw_sha = digest(payload)
    return AcceptedHandoff(job_id, payload, raw_sha, first_status_rel)


def gap_reason_text(value: Any) -> str:
    """Extract the human-readable reason string from a producer-gap/1 mapping or string."""
    if isinstance(value, Mapping):
        for key in ("reason", "summary", "detail", "message", "code"):
            text = value.get(key)
            if isinstance(text, str) and text:
                return text
    return str(value)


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
    if not latest_path.is_file():
        return None
    try:
        latest = json.loads(latest_path.read_text(encoding="utf-8"))
        rel = str(latest.get("handoff_path") or "")
        handoff_path = (resolved_run_root / rel).resolve()
        if resolved_run_root not in handoff_path.parents or not handoff_path.is_file():
            return None
        handoff = json.loads(handoff_path.read_text(encoding="utf-8"))
        count_work("handoff_validations")
        return AcceptedHandoff(job_id, handoff, file_sha256(handoff_path), rel)
    except (OSError, ValueError, TypeError):
        return None


def handoff_manifests(run_root: Path, handoff: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    """Verified retrieval manifests published by a completed job, in deterministic order."""
    found: dict[tuple[str, str], Mapping[str, Any]] = {}
    for output in handoff.get("outputs", {}).values():
        reference = output.get("index_manifest") if isinstance(output, Mapping) else None
        if not isinstance(reference, Mapping) or not isinstance(reference.get("path"), str):
            continue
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


def shard_key(shard: Mapping[str, Any]) -> tuple[str, str]:
    return str(shard["name"]), str(shard.get("shard_id", "default"))


def as_identity(shard: Mapping[str, Any]) -> IndexIdentity:
    return IndexIdentity(**{**{key: shard[key] for key in (
        "name", "schema", "sha256", "fingerprint", "relative_path", "producer")},
        "gaps": tuple(shard.get("gaps", ())), "shard_id": str(shard.get("shard_id", "default"))})


def open_shard(run_root: Path, shard: Mapping[str, Any], *, selection: IndexSelection | None = None,
               manifest: Mapping[str, Any] | None = None) -> sqlite3.Connection:
    if selection is not None:
        if manifest is None:
            raise ValueError("selected store requires its verified manifest context")
        return open_selected_shard(run_root, shard, selection=selection, manifest=manifest)
    path = (run_root / str(shard["relative_path"])).resolve()
    if run_root.resolve() not in path.parents or not path.is_file():
        raise ValueError(f"index shard is unavailable: {shard_key(shard)}")
    database = sqlite3.connect(f"file:{path.as_posix()}?mode=ro&immutable=1", uri=True)
    database.row_factory = sqlite3.Row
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
    with opened as database:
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


class ShardSet:
    """A fixed list of accepted shards with bounded, deterministic row iteration."""

    def __init__(self, run_root: Path, shards: Iterable[Mapping[str, Any]], *,
                 selection: IndexSelection | None = None, manifest: Mapping[str, Any] | None = None):
        self.run_root = Path(run_root)
        self.shards = tuple(sorted(shards, key=shard_key))
        self.selection, self.manifest = selection, manifest
        self._selected_shards = frozenset(canonical_json(shard) for shard in self.shards) if selection is not None else ()

    def _open_shard(self, shard: Mapping[str, Any]) -> sqlite3.Connection:
        if self.selection is None:
            return open_shard(self.run_root, shard)
        if canonical_json(shard) not in self._selected_shards:
            raise ValueError("index is outside the selected store")
        return open_shard(self.run_root, shard, selection=self.selection, manifest=self.manifest)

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
                 limit: int | None = None) -> Iterator[dict[str, Any]]:
        """Yield entity rows in (shard, identity) order; ``limit`` bounds the total rows returned."""
        return self._entity_rows(shards, kinds=kinds, limit=limit)

    def behavior_assignments(self, shard: Mapping[str, Any], limit: int) -> Iterator[dict[str, Any]]:
        """Page the qualified assignments, without spending the behavior bound on unrelated tags."""
        return self._entity_rows((shard,), kinds=("tag_assignment",), limit=limit, behavior_only=True)

    def _entity_rows(self, shards: Iterable[Mapping[str, Any]], *, kinds: Sequence[str],
                     limit: int | None, behavior_only: bool = False) -> Iterator[dict[str, Any]]:
        remaining = limit
        for shard in sorted(shards, key=shard_key):
            sql = ("SELECT e.identity, e.kind, e.native_id, e.name, e.text, e.payload_json, "
                   + ", ".join(f"l.{name}" for name in _LOCATION) +
                   " FROM entities e LEFT JOIN locations l ON l.entity_id = e.identity")
            parameters: list[Any] = []
            if kinds:
                sql += " WHERE e.kind IN (" + ",".join("?" for _ in kinds) + ")"
                parameters.extend(kinds)
            if behavior_only:
                sql += " AND json_type(e.payload_json, '$.evidence[0].behavior') = 'object'"
            sql += " ORDER BY e.identity"
            if remaining is not None:
                sql += " LIMIT ?"
                parameters.append(remaining)
            with self._open_shard(shard) as database:
                for row in database.execute(sql, parameters):
                    location = None if row["path"] is None else {name: row[name] for name in _LOCATION}
                    yield {"identity": row["identity"], "kind": row["kind"], "native_id": row["native_id"],
                           "name": row["name"], "text": row["text"], "payload": json.loads(row["payload_json"]),
                           "location": location, "index": shard["name"],
                           "shard_id": str(shard.get("shard_id", "default")),
                           "job": shard.get("producer", {}).get("job")}
                    if remaining is not None:
                        remaining -= 1
                        if remaining <= 0:
                            return

    def relations(self, shards: Iterable[Mapping[str, Any]], *, kinds: Sequence[str] = ()) -> Iterator[dict[str, Any]]:
        for shard in sorted(shards, key=shard_key):
            sql = "SELECT relation_id, kind, source_id, target_id, exact, confidence, ambiguity, payload_json FROM relations"
            parameters: list[Any] = []
            if kinds:
                sql += " WHERE kind IN (" + ",".join("?" for _ in kinds) + ")"
                parameters.extend(kinds)
            with self._open_shard(shard) as database:
                for row in database.execute(sql + " ORDER BY relation_id", parameters):
                    yield {"kind": row["kind"], "source_id": row["source_id"], "target_id": row["target_id"],
                           "exact": bool(row["exact"]), "confidence": float(row["confidence"]),
                           "ambiguity": row["ambiguity"], "payload": json.loads(row["payload_json"]),
                           "index": shard["name"], "shard_id": str(shard.get("shard_id", "default"))}

    def coverage(self, shards: Iterable[Mapping[str, Any]]) -> list[dict[str, Any]]:
        rows: list[dict[str, Any]] = []
        for shard in sorted(shards, key=shard_key):
            with self._open_shard(shard) as database:
                rows.extend({"index": shard["name"], "shard_id": str(shard.get("shard_id", "default")),
                             "area": row["area"], "status": row["status"], "gap": row["gap"]}
                            for row in database.execute("SELECT area, status, gap FROM coverage ORDER BY area, status, gap"))
        return rows

    def entity_ids(self) -> set[str]:
        found: set[str] = set()
        for shard in self.shards:
            with self._open_shard(shard) as database:
                found.update(str(row[0]) for row in database.execute("SELECT identity FROM entities"))
        return found
