"""The full check of every published attack chain, done once and recorded for later readers.

:func:`chains.verify_publication` parses every chain, proposal and receipt, which takes long when there are a
hundred thousand chains. The inference review does it once and keeps a record: the hash of the code and of the
schemas that decided, and a list of every file the check read with the hash it had. A later reader with the same
code and schemas hashes all those files again and does not repeat the rest. A file that is missing or changed is an
:class:`IntegrityError` and never a reason to check again.
"""
from __future__ import annotations

from collections import deque
from collections.abc import Iterator, Mapping
from functools import lru_cache
import hashlib
from itertools import islice
import json
from pathlib import Path
from typing import Any

from appsec_review.review import attack_chains, identity, ledger, models
from appsec_review.review.ledger import Projection
from appsec_review.review.models import IntegrityError
from appsec_review.runtime import capacity
from appsec_review.storage import atomic, canonical_json, file_sha256, rows
from appsec_review.storage.shared import PublicationThreadPoolExecutor

from . import chains, finding_paths
from . import schemas as schema_module

RECORD_SCHEMA = "appsec-review/attack-chain-check/1"
FILES_NAME = "attack-chain-files.jsonl"
_FILES_AT_A_TIME = 256


@lru_cache(maxsize=1)
def checker_sha256() -> str:
    """The code that decides whether a chain is valid, as one hash of its source files."""
    modules = (attack_chains, atomic, chains, finding_paths, identity, ledger, models, rows, schema_module)
    digest = hashlib.sha256()
    for path in sorted({Path(__file__), *(Path(str(module.__file__)) for module in modules)}, key=lambda item: item.name):
        digest.update(f"{path.name}\0{hashlib.sha256(path.read_bytes()).hexdigest()}\n".encode())
    return digest.hexdigest()


def _schemas_sha256(schemas) -> str:
    return hashlib.sha256(canonical_json(schemas.documents)).hexdigest()


def perform(run_root: Path, projection: Projection, reference: Mapping[str, Any], schemas, run_id: str, *,
            projection_sha256: str, out_dir: Path) -> tuple[dict[str, Any], dict[str, Any]]:
    """Check every chain in full; returns the manifest and the record for :func:`confirm`."""
    manifest: dict[str, Any] = {}
    count = 0

    def lines() -> Iterator[bytes]:
        nonlocal count
        seen: deque[attack_chains.Artifact] = deque()
        checked = chains.verified_chains(run_root, projection, reference, schemas, run_id, read=seen.append)
        for manifest_ in checked:
            manifest.update(manifest_)
            while seen:
                artifact = seen.popleft()
                count += 1
                yield canonical_json([artifact.path, artifact.sha256])

    path = Path(out_dir) / FILES_NAME
    atomic.atomic_chunks(path, lines())
    return manifest, {
        "schema": RECORD_SCHEMA, "checker_sha256": checker_sha256(), "schemas_sha256": _schemas_sha256(schemas),
        "manifest_sha256": reference["sha256"], "projection_sha256": projection_sha256,
        "chains": len(manifest["items"]),
        "files": {"path": path.resolve().relative_to(Path(run_root).resolve()).as_posix(),
                  "sha256": file_sha256(path), "rows": count}}


def confirm(run_root: Path, projection: Projection, reference: Mapping[str, Any], schemas, run_id: str,
            record: Mapping[str, Any] | None, *, projection_sha256: str) -> dict[str, Any]:
    """The verified manifest. Only without a usable record is every chain checked in full again."""
    if not isinstance(record, Mapping) or record.get("schema") != RECORD_SCHEMA:
        return chains.verify_publication(run_root, projection, reference, schemas, run_id)
    if record["manifest_sha256"] != reference["sha256"] or record["projection_sha256"] != projection_sha256:
        raise IntegrityError("the attack-chain check belongs to another manifest or claim ledger")
    _require_unchanged(Path(run_root), record["files"])
    if record["checker_sha256"] != checker_sha256() or record["schemas_sha256"] != _schemas_sha256(schemas):
        return chains.verify_publication(run_root, projection, reference, schemas, run_id)
    manifest, _receipts = chains.verify_manifest(run_root, projection, reference, schemas, run_id)
    if record["chains"] != len(manifest["items"]):
        raise IntegrityError("the attack-chain check covers another number of chains")
    return manifest


def _require_unchanged(run_root: Path, listed: Mapping[str, Any]) -> None:
    path = run_root / str(listed["path"])
    if not path.is_file() or file_sha256(path) != listed["sha256"]:
        raise IntegrityError("the list of files behind the attack-chain check is missing or changed")

    def changed(lines: list[bytes]) -> str | None:
        for line in lines:
            name, expected = json.loads(line)
            try:
                with (run_root / name).open("rb") as stream:
                    if hashlib.file_digest(stream, "sha256").hexdigest() != expected:
                        return name
            except OSError:
                return name
        return None

    rows_seen = 0
    pending: deque = deque()
    workers = capacity.lookup_slots(1, int(listed["rows"]))
    with path.open("rb") as stream, PublicationThreadPoolExecutor(workers, thread_name_prefix="chain-files") as pool:
        while True:
            lines = list(islice(stream, _FILES_AT_A_TIME))
            rows_seen += len(lines)
            if lines:
                pending.append(pool.submit(changed, lines))
            while pending and (not lines or len(pending) > 2 * workers):
                name = pending.popleft().result()
                if name is not None:
                    pool.shutdown(wait=False, cancel_futures=True)
                    raise IntegrityError(f"an attack-chain file is missing or changed after its check: {name}")
            if not lines:
                break
    if rows_seen != listed["rows"]:
        raise IntegrityError("the list of files behind the attack-chain check is incomplete")


__all__ = ["FILES_NAME", "RECORD_SCHEMA", "checker_sha256", "confirm", "perform"]
