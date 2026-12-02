"""Run-scoped ledger and terminal cleanup for ephemeral derived Docker child images."""

from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from appsec_review.storage import FileLock, atomic_json

from .build_executor import Runner, _run

DERIVED_IMAGES_SCHEMA = "appsec-review/derived-images/1"
DERIVED_IMAGES_CLEANUP_SCHEMA = "appsec-review/derived-images-cleanup/1"
EPHEMERAL_TAG_PREFIXES = (
    "appsec-review-project-",
    "appsec-review-project-base:",
    "appsec-review-codeql:",
    "appsec-review-codeql-base:",
    "appsec-review-codeql-source:",
)


def _ledger_paths(run_root: Path) -> tuple[Path, Path, Path]:
    directory = run_root / "data" / "orchestration"
    return (
        directory / "derived-images.json",
        directory / "derived-images-cleanup.json",
        directory / "derived-images.lock",
    )


def _validate_ephemeral_tag(tag: str) -> str:
    value = str(tag).strip()
    if not value or not value.startswith(EPHEMERAL_TAG_PREFIXES):
        raise ValueError(f"refusing non-ephemeral derived image tag: {tag!r}")
    return value


def record_run_derived_image(
    run_root: Path | None,
    *,
    kind: str,
    tag: str,
    image_id: str,
    base_image_id: str,
    protected_image_ids: Sequence[str] = (),
    helper_tags: Sequence[str] = (),
) -> None:
    """Record a throwaway derived child image created or bound for ``run_root``."""
    if run_root is None:
        return
    checked_tag = _validate_ephemeral_tag(tag)
    checked_helpers = tuple(dict.fromkeys(_validate_ephemeral_tag(item) for item in helper_tags))
    if not image_id.startswith("sha256:") or not base_image_id.startswith("sha256:"):
        raise ValueError("derived image ledger requires immutable sha256 image ids")
    if image_id == base_image_id:
        return
    protected = sorted({base_image_id, *(str(item) for item in protected_image_ids if str(item).startswith("sha256:"))})
    ledger_path, _cleanup_path, lock_path = _ledger_paths(run_root)
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    now = datetime.now(timezone.utc).isoformat()
    entry = {
        "kind": str(kind),
        "tag": checked_tag,
        "image_id": str(image_id),
        "base_image_id": str(base_image_id),
        "protected_image_ids": protected,
        "helper_tags": list(checked_helpers),
        "recorded_at": now,
    }
    with FileLock(lock_path):
        entries: list[dict[str, Any]] = []
        if ledger_path.is_file():
            try:
                existing = json.loads(ledger_path.read_text(encoding="utf-8"))
                if isinstance(existing, Mapping) and isinstance(existing.get("entries"), list):
                    entries = [dict(item) for item in existing["entries"] if isinstance(item, Mapping)]
            except (OSError, json.JSONDecodeError):
                entries = []
        replaced = False
        for index, current in enumerate(entries):
            if current.get("kind") == entry["kind"] and current.get("tag") == entry["tag"]:
                merged_helpers = list(dict.fromkeys([*current.get("helper_tags", ()), *checked_helpers]))
                merged_protected = sorted({*current.get("protected_image_ids", ()), *protected})
                entries[index] = {
                    **entry,
                    "helper_tags": merged_helpers,
                    "protected_image_ids": merged_protected,
                }
                replaced = True
                break
        if not replaced:
            entries.append(entry)
        atomic_json(ledger_path, {
            "schema": DERIVED_IMAGES_SCHEMA,
            "updated_at": now,
            "entries": entries,
        })


def _inspect_exists(runner: Callable[[Sequence[str], int], tuple[int, bytes, bytes, bool]], reference: str) -> bool:
    code, stdout, _stderr, timed_out = runner(
        ("docker", "image", "inspect", reference, "--format", "{{.Id}}"), 30
    )
    return not timed_out and code == 0 and stdout.decode("utf-8", "replace").strip().startswith("sha256:")


def _inspect_repo_tags(runner: Callable[[Sequence[str], int], tuple[int, bytes, bytes, bool]], image_id: str) -> list[str] | None:
    code, stdout, _stderr, timed_out = runner(
        ("docker", "image", "inspect", image_id, "--format", "{{json .RepoTags}}"), 30
    )
    if timed_out or code != 0:
        return None
    try:
        parsed = json.loads(stdout.decode("utf-8", "replace").strip() or "[]")
    except json.JSONDecodeError:
        return None
    if parsed is None:
        return []
    return [str(item) for item in parsed] if isinstance(parsed, list) else None


def cleanup_run_derived_images(
    run_root: Path,
    *,
    log: Any = None,
    run_id: str | None = None,
    trigger: str = "manual",
    dagster_run_id: str | None = None,
    runner: Runner | None = None,
) -> dict[str, Any]:
    """Remove all throwaway derived Docker tags and unreferenced child layers recorded for ``run_root``."""
    ledger_path, cleanup_path, lock_path = _ledger_paths(run_root)
    if not ledger_path.is_file():
        return {
            "schema": DERIVED_IMAGES_CLEANUP_SCHEMA,
            "entries": 0,
            "removed_tags": [],
            "already_absent_tags": [],
            "removed_images": [],
            "errors": [],
        }
    exec_runner = runner or _run
    with FileLock(lock_path):
        try:
            document = json.loads(ledger_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            receipt = {
                "schema": DERIVED_IMAGES_CLEANUP_SCHEMA,
                "cleaned_at": datetime.now(timezone.utc).isoformat(),
                "entries": 0,
                "removed_tags": [],
                "already_absent_tags": [],
                "removed_images": [],
                "errors": [f"ledger_unreadable: {type(exc).__name__}: {exc}"],
            }
            atomic_json(cleanup_path, receipt)
            return receipt
        raw_entries = document.get("entries", []) if isinstance(document, Mapping) else []
        entries = [item for item in raw_entries if isinstance(item, Mapping)]
        if not entries:
            return {
                "schema": DERIVED_IMAGES_CLEANUP_SCHEMA,
                "entries": 0,
                "removed_tags": [],
                "already_absent_tags": [],
                "removed_images": [],
                "errors": [],
            }
        protected_ids: set[str] = set()
        for item in entries:
            base_id = str(item.get("base_image_id", ""))
            if base_id.startswith("sha256:"):
                protected_ids.add(base_id)
            for pid in item.get("protected_image_ids", ()) or ():
                if str(pid).startswith("sha256:"):
                    protected_ids.add(str(pid))

        removed_tags: list[str] = []
        already_absent_tags: list[str] = []
        removed_images: list[str] = []
        errors: list[str] = []
        seen_tags: set[str] = set()

        # Process in reverse creation order so child layers (e.g. CodeQL over derived project image)
        # are untagged and deleted before the parent derived project layer they were built FROM.
        for item in reversed(entries):
            candidate_tags = [item.get("tag"), *(item.get("helper_tags", ()) or ())]
            for raw_tag in candidate_tags:
                if not raw_tag:
                    continue
                try:
                    checked_tag = _validate_ephemeral_tag(str(raw_tag))
                except ValueError as exc:
                    errors.append(str(exc))
                    continue
                if checked_tag in seen_tags:
                    continue
                seen_tags.add(checked_tag)
                if not _inspect_exists(exec_runner, checked_tag):
                    already_absent_tags.append(checked_tag)
                    continue
                code, _stdout, stderr, timed_out = exec_runner(("docker", "image", "rm", checked_tag), 60)
                if not timed_out and code == 0:
                    removed_tags.append(checked_tag)
                else:
                    detail = "timed out" if timed_out else stderr[:512].decode("utf-8", "replace").strip()
                    errors.append(f"{checked_tag}: {detail or f'exit {code}'}")

        # Remove any derived child image IDs that still exist untagged (never touching base/source images).
        # Note: a derived project image ID may appear in a child CodeQL entry's protected_image_ids; only
        # true non-derived base/source images should remain protected once all child images are removed.
        derived_ids: list[str] = []
        for item in reversed(entries):
            img_id = str(item.get("image_id", ""))
            if img_id.startswith("sha256:") and img_id not in derived_ids:
                derived_ids.append(img_id)
        pinned_base_ids = {
            pid for pid in protected_ids if pid not in set(derived_ids)
        }
        for img_id in derived_ids:
            if img_id in pinned_base_ids:
                continue
            repo_tags = _inspect_repo_tags(exec_runner, img_id)
            if repo_tags is None:
                continue
            if repo_tags == []:
                code, _stdout, stderr, timed_out = exec_runner(("docker", "image", "rm", img_id), 60)
                if not timed_out and code == 0:
                    removed_images.append(img_id)
                else:
                    detail = "timed out" if timed_out else stderr[:512].decode("utf-8", "replace").strip()
                    errors.append(f"{img_id}: {detail or f'exit {code}'}")

        receipt = {
            "schema": DERIVED_IMAGES_CLEANUP_SCHEMA,
            "cleaned_at": datetime.now(timezone.utc).isoformat(),
            "entries": len(entries),
            "removed_tags": removed_tags,
            "already_absent_tags": already_absent_tags,
            "removed_images": removed_images,
            "errors": errors,
        }
        atomic_json(cleanup_path, receipt)
        if log is not None and run_id is not None:
            details: dict[str, Any] = {
                "entries": len(entries),
                "removed_tag_count": len(removed_tags),
                "removed_image_count": len(removed_images),
                "already_absent_tag_count": len(already_absent_tags),
                "error_count": len(errors),
            }
            if dagster_run_id is not None:
                details["dagster_run_id"] = dagster_run_id
            log.write(
                "DERIVED_IMAGES_CLEANED",
                run_id=run_id,
                trigger=trigger,
                orchestrator="dagster",
                details=details,
            )
        return receipt
