from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import shutil
import ssl
from typing import Any, Callable, Mapping
import urllib.parse
import urllib.request
import uuid

from appsec_review.storage import FileLock, atomic_json, file_sha256
from appsec_review.storage.atomic import canonical_json


def stamp() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def require_beneath(root: Path, path: Path, label: str) -> Path:
    resolved_root = root.resolve()
    resolved = path.resolve()
    if resolved != resolved_root and resolved_root not in resolved.parents:
        raise ValueError(f"{label} escapes {resolved_root}")
    return resolved


class HttpDownloader:
    def __init__(self, *, timeout_seconds: float = 300, user_agent: str = "appsec-review-feed-sync/1",
                 allow_redirects: bool = True):
        self.timeout_seconds = timeout_seconds
        self.user_agent = user_agent
        self.allow_redirects = allow_redirects

    def download(self, url: str, destination: Path, *, max_bytes: int, allowed_hosts: tuple[str, ...]) -> dict[str, Any]:
        parsed = urllib.parse.urlsplit(url)
        if parsed.scheme != "https" or parsed.hostname not in allowed_hosts or parsed.username or parsed.password:
            raise ValueError(f"source URL is outside the configured HTTPS host allowlist: {url}")
        request = urllib.request.Request(url, headers={"User-Agent": self.user_agent, "Accept": "*/*"})
        digest = hashlib.sha256()
        total = 0
        destination.parent.mkdir(parents=True, exist_ok=True)
        context = ssl.create_default_context()
        allow_redirects = self.allow_redirects
        redirects: list[str] = []

        def validate_source(value: str) -> None:
            target = urllib.parse.urlsplit(value)
            if (target.scheme != "https" or target.hostname != parsed.hostname
                    or (target.port or 443) != (parsed.port or 443) or target.username or target.password):
                raise ValueError("feed redirect is outside the configured HTTPS source identity")

        class SourceRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, request, file, code, message, headers, newurl):
                if not allow_redirects:
                    raise ValueError("feed download redirects are disabled")
                validate_source(newurl)
                redirected = super().redirect_request(request, file, code, message, headers, newurl)
                if redirected is not None:
                    redirects.append(newurl)
                return redirected

        opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=context), SourceRedirect())
        response = opener.open(request, timeout=self.timeout_seconds)
        with response, destination.open("xb") as output:
            effective_url = response.geturl()
            validate_source(effective_url)
            status = getattr(response, "status", 200)
            if status != 200:
                raise RuntimeError(f"download returned HTTP {status}: {url}")
            declared = response.headers.get("Content-Length")
            if declared is not None:
                declared = int(declared)
                if declared > max_bytes:
                    raise ValueError(f"download exceeds configured byte bound: {url}")
            for chunk in iter(lambda: response.read(1024 * 1024), b""):
                total += len(chunk)
                if total > max_bytes:
                    raise ValueError(f"download exceeded configured byte bound: {url}")
                digest.update(chunk)
                output.write(chunk)
            if declared is not None and total != declared:
                raise ValueError(
                    f"download Content-Length mismatch: expected {declared} bytes, received {total}: {url}")
            output.flush()
            os.fsync(output.fileno())
            return {
                "url": url,
                "effective_url": effective_url,
                "redirects": redirects,
                "sha256": digest.hexdigest(),
                "size_bytes": total,
                "etag": response.headers.get("ETag"),
                "last_modified": response.headers.get("Last-Modified"),
                "retrieved_at": stamp(),
            }


def compute_snapshot_id(unsigned: Mapping[str, Any]) -> str:
    return "sha256-" + hashlib.sha256(canonical_json(unsigned)).hexdigest()[:24]


def matches_snapshot_content_id(snapshot_id: str, unsigned: Mapping[str, Any]) -> bool:
    if not isinstance(snapshot_id, str) or not snapshot_id:
        return False
    if snapshot_id == compute_snapshot_id(unsigned):
        return True
    legacy_bytes = json.dumps(
        unsigned,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    return snapshot_id == "sha256-" + hashlib.sha256(legacy_bytes).hexdigest()[:24]


def publish_snapshot(
    root: Path,
    *,
    feed_id: str,
    schema: str,
    files: Mapping[str, Path],
    manifest_fields: Mapping[str, Any],
    max_manifest_bytes: int | None = None,
) -> dict[str, Any]:
    from appsec_review.storage.feed_provenance import check_root
    from appsec_review.storage.shared import current, safe_path
    check_root(root, feed_id, producing=True)
    root.mkdir(parents=True, exist_ok=True)
    entries: dict[str, dict[str, Any]] = {}
    for logical, source in sorted(files.items()):
        logical_path = Path(logical)
        if logical_path.is_absolute() or ".." in logical_path.parts or not source.is_file() or source.is_symlink():
            raise ValueError(f"unsafe publication file: {logical}")
        entries[logical_path.as_posix()] = {
            "sha256": file_sha256(source),
            "size_bytes": source.stat().st_size,
        }
    unsigned = {
        "schema": schema,
        "feed_id": feed_id,
        **dict(manifest_fields),
        "files": entries,
    }
    if current() is not None:
        unsigned["publication_provenance"] = "required-v1"
    snapshot_id = compute_snapshot_id(unsigned)
    manifest = {**unsigned, "snapshot_id": snapshot_id}
    if max_manifest_bytes is not None and len(canonical_json(manifest)) > max_manifest_bytes:
        raise ValueError(f"{feed_id} manifest exceeds its byte bound")
    with FileLock(root / "locks" / "writer.lock"):
        stage = safe_path(root, "staging/" + snapshot_id + "-" + uuid.uuid4().hex[:8])
        stage.mkdir(parents=True, exist_ok=False)
        try:
            for logical, source in sorted(files.items()):
                destination = safe_path(stage, logical)
                destination.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(source, destination)
            atomic_json(stage / "manifest.json", manifest)
            verify_snapshot_directory(stage, manifest)
            destination = safe_path(root, f"snapshots/{snapshot_id}")
            destination.parent.mkdir(parents=True, exist_ok=True)
            if destination.exists():
                existing_path = safe_path(destination, "manifest.json")
                existing = json.loads(existing_path.read_text(encoding="utf-8"))
                verify_snapshot_directory(destination, existing)
                if existing_path.read_bytes() != canonical_json(manifest):
                    raise ValueError("snapshot identity collision")
                shutil.rmtree(stage)
            else:
                os.replace(stage, destination)
            from appsec_review.storage.feed_provenance import record_snapshot
            record_snapshot(root, feed_id, snapshot_id, computed=True)
            pointer = {
                "schema": "appsec-review/feed-pointer/1",
                "feed_id": feed_id,
                "snapshot_id": snapshot_id,
                "manifest_sha256": file_sha256(destination / "manifest.json"),
                "published_at": stamp(),
            }
            atomic_json(root / "current.json", pointer)
            return pointer
        except BaseException:
            if stage.exists():
                shutil.rmtree(stage)
            raise


def verify_snapshot_directory(directory: Path, manifest: Mapping[str, Any]) -> dict[str, Any]:
    from appsec_review.storage.shared import safe_path
    if manifest.get("snapshot_id") is None or not isinstance(manifest.get("files"), Mapping):
        raise ValueError("invalid snapshot manifest")
    checked = 0
    for logical, entry in manifest["files"].items():
        path = safe_path(directory, logical)
        if not path.is_file() or path.is_symlink():
            raise ValueError(f"published file is missing: {logical}")
        if path.stat().st_size != entry["size_bytes"] or file_sha256(path) != entry["sha256"]:
            raise ValueError(f"published file integrity mismatch: {logical}")
        checked += 1
    return {"snapshot_id": manifest["snapshot_id"], "verified_files": checked}


POINTER_SCHEMAS = ("appsec-review/feed-pointer/1", "appsec-review/nvd-current-pointer/1")


def verify_current(root: Path, expected_feed: str, *,
                   manifest_validator: Callable[[Mapping[str, Any]], None] | None = None,
                   max_manifest_bytes: int | None = None,
                   pointer: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """Verify a returned publication pointer, or current; record immutable consumption provenance."""
    from appsec_review.storage.feed_provenance import check_root, record_snapshot
    from appsec_review.storage.shared import safe_path
    check_root(root, expected_feed)
    if pointer is None:
        pointer_path = safe_path(root, "current.json")
        if max_manifest_bytes is not None and pointer_path.stat().st_size > max_manifest_bytes:
            raise ValueError(f"{expected_feed} pointer exceeds its byte bound")
        pointer = json.loads(pointer_path.read_text(encoding="utf-8"))
    else:
        pointer = dict(pointer)
        if max_manifest_bytes is not None and len(canonical_json(pointer)) > max_manifest_bytes:
            raise ValueError(f"{expected_feed} pointer exceeds its byte bound")
    if pointer.get("schema") not in POINTER_SCHEMAS or pointer.get("feed_id") != expected_feed:
        raise ValueError(f"invalid {expected_feed} current pointer")
    directory = safe_path(root, f"snapshots/{pointer['snapshot_id']}")
    manifest_path = safe_path(root, f"snapshots/{pointer['snapshot_id']}/manifest.json")
    if max_manifest_bytes is not None and manifest_path.stat().st_size > max_manifest_bytes:
        raise ValueError(f"{expected_feed} manifest exceeds its byte bound")
    if file_sha256(manifest_path) != pointer["manifest_sha256"]:
        raise ValueError(f"{expected_feed} manifest hash mismatch")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if manifest.get("snapshot_id") != pointer["snapshot_id"] or manifest.get("feed_id") != expected_feed:
        raise ValueError(f"{expected_feed} snapshot identity mismatch")
    if manifest_validator is not None:
        manifest_validator(manifest)
    verified = verify_snapshot_directory(directory, manifest)
    provenance = record_snapshot(root, expected_feed, pointer["snapshot_id"], computed=False)
    from appsec_review.storage.feed_provenance import observe_snapshot
    observe_snapshot(expected_feed, pointer["snapshot_id"], pointer["manifest_sha256"])
    return {**verified, "manifest_sha256": pointer["manifest_sha256"], "directory": str(directory),
            **({"provenance": provenance} if provenance is not None else {})}


def publish_metadata(metadata_root: Path, kind: str, identity: str, value: Mapping[str, Any]) -> Path:
    if not identity or not identity.replace("_", "a").replace("-", "a").isalnum():
        raise ValueError("metadata identity is invalid")
    path = metadata_root / kind / f"{identity}.json"
    require_beneath(metadata_root, path, "metadata path")
    atomic_json(path, dict(value))
    return path
