"""Select accepted source artifacts, not filesystem trees, for the generated AST lane."""
from __future__ import annotations

from collections.abc import Mapping
import hashlib
from pathlib import Path, PurePosixPath
from typing import Any

from appsec_review.jobs.cataloging import LANGUAGES
from appsec_review.jobs.build_outcome import build_succeeded
from appsec_review.jobs.delivery_scope import delivery_gap, scope_fields, source_in_scope
from appsec_review.jobs.job_language_build import load_accepted_language_build
from appsec_review.jobs.job_artifact_indexing.job import _validate_receipts
from appsec_review.jobs.job_project_build.enforcement import gap_text
from appsec_review.retrieval.source_resolution import generated_path, publish_source
from appsec_review.storage.shared import safe_path
from appsec_review.runtime.scope import supplied_run_path


_SOURCE_KINDS = frozenset({"generated-source", "generated-code", "generated-java-source",
                          "generated-kotlin-source", "generated-autoload", "generated-declaration"})
_LANGUAGES = {**LANGUAGES, ".jsx": "JavaScript", ".mjs": "JavaScript", ".cjs": "JavaScript",
              ".mts": "TypeScript", ".cts": "TypeScript", ".kts": "Kotlin"}

MAX_GENERATED_FILES = 4096
MAX_GENERATED_TOTAL_BYTES = 134_217_728


def load_generated_sources(
    run_root: Path,
    *,
    target_snapshot: str,
    relevant: bool,
    max_files: int = MAX_GENERATED_FILES,
    max_file_bytes: int = 2 * 1024 * 1024,
    max_total_bytes: int = MAX_GENERATED_TOTAL_BYTES,
    output_dir: Path | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, str]], str | None]:
    if min(max_files, max_file_bytes, max_total_bytes) < 1:
        raise ValueError("generated source bounds must be positive")
    max_file_bytes = min(max_file_bytes, 16 * 1024 * 1024)
    from appsec_review.indexing.store import accepted_handoff
    if accepted_handoff(run_root, "job_language_build") is None:
        return [], ([{"path": "@generated", "reason": "generated_source_producer_unavailable"}]
                    if relevant else []), None
    accepted = load_accepted_language_build(run_root)
    if accepted.get("source_fingerprint") != target_snapshot:
        raise ValueError("generated source producer target snapshot differs")
    rows: list[dict[str, Any]] = []
    top_level_gaps = [gap_text(gap).strip() for gap in list(accepted.get("gaps", ()))[:1000]]
    attributed_gap_texts: set[str] = set()
    gaps: list[dict[str, str]] = []
    selected_count = total = examined = 0
    max_files, max_total_bytes = min(max_files, 100_000), min(max_total_bytes, 2_147_483_648)
    metadata_bound = max(100_000, max_files * 4)
    for receipt in accepted.get("receipts", ()):
        examined += 1
        if examined > metadata_bound:
            gaps.append({"path": "@generated", "reason": "generated_source_metadata_bound"})
            break
        if not isinstance(receipt, Mapping):
            raise ValueError("generated source receipt is invalid")
        unit_path = str(receipt.get("build_unit_id", "@generated"))
        unit_prefix = f"{unit_path}: "
        for gap in list(receipt.get("gaps", ()))[:1000]:
            raw_text = gap_text(gap).strip()
            if not raw_text:
                continue
            attributed_gap_texts.add(raw_text)
            attributed_gap_texts.add(f"{unit_path}: {raw_text}")
            clean_text = (
                raw_text.removeprefix(unit_prefix).strip() or raw_text
                if unit_path != "@generated" and raw_text.startswith(unit_prefix)
                else raw_text
            )
            attributed_gap_texts.add(clean_text)
            gaps.append({"path": unit_path, "reason": f"generated_source_producer_gap: {clean_text}"})
        selected = []
        exhausted = False
        for raw in receipt.get("artifacts", ()):
            examined += 1
            if examined > metadata_bound:
                gaps.append({"path": "@generated", "reason": "generated_source_metadata_bound"})
                exhausted = True
                break
            if not isinstance(raw, Mapping):
                raise ValueError("generated source artifact is invalid")
            if not source_in_scope(raw):
                continue
            if supplied_run_path(str(raw.get("path", ""))):
                raise ValueError("supplied platform path entered generated source intake")
            original = str(raw.get("workspace_path", ""))
            language = _LANGUAGES.get(PurePosixPath(original).suffix.lower())
            if language is None or (raw.get("kind") not in _SOURCE_KINDS and
                    raw.get("scope_role") not in {"deliverable", "shipped_dependency"}):
                continue
            if raw.get("artifact_origin") not in {"accepted-input", "build-output"}:
                raise ValueError("generated source artifact has unaccepted origin")
            size = raw.get("size_bytes")
            if type(size) is not int or size < 0:
                raise ValueError("generated source byte size is invalid")
            if size > max_file_bytes:
                gaps.append({"path": original, "reason": "generated_source_file_byte_bound"})
                continue
            if selected_count >= max_files or total + size > max_total_bytes:
                gaps.append({"path": "@generated", "reason": "generated_source_lane_bound"})
                exhausted = True
                break
            selected_count += 1
            total += size
            selected.append(dict(raw))
        if not selected:
            # Products-exist question: no selected sources is not evidence of a failed build.
            if not build_succeeded(receipt) or receipt.get("terminal_status") not in {
                    "SUCCEEDED", "COMPLETED_WITH_GAPS"}:
                gaps.append({"path": str(receipt.get("build_unit_id", "@generated")),
                             "reason": "generated_source_build_unsuccessful"})
            if exhausted:
                break
            continue
        manifest = receipt.get("workspace_manifest")
        if (not isinstance(manifest, Mapping) or supplied_run_path(str(manifest.get("path", "")))
                or safe_path(run_root, str(manifest.get("path", ""))).stat().st_size > 16 * 1024 * 1024):
            raise ValueError("generated source workspace manifest unavailable or exceeds bound")
        verified, _ = _validate_receipts(run_root, target_snapshot, [{**receipt, "artifacts": selected}])
        for artifact in verified[0]["validated_artifacts"]:
            fields = scope_fields(artifact)
            artifact.update(fields)
            source = safe_path(run_root, artifact["path"])
            with source.open("rb") as stream:
                data = stream.read(max_file_bytes + 1)
            if len(data) != artifact["size_bytes"] or hashlib.sha256(data).hexdigest() != artifact["sha256"]:
                raise ValueError("generated source changed before detached publication")
            try:
                data.decode("utf-8")
            except UnicodeDecodeError:
                gaps.append({"path": artifact["workspace_path"], "reason": "generated_source_not_utf8"})
                continue
            logical = generated_path(artifact["canonical_identity"], artifact["workspace_path"])
            backing = publish_source(
                run_root,
                target_snapshot=target_snapshot,
                logical_path=logical,
                artifact=artifact,
                build_unit_id=str(receipt["build_unit_id"]),
                handoff_sha256=str(accepted["language_build_handoff_sha256"]),
                data=data,
                output_dir=output_dir,
            )
            row = {
                "path": logical, "sha256": artifact["sha256"], "size_bytes": len(data),
                "language": _LANGUAGES[PurePosixPath(artifact["workspace_path"]).suffix.lower()],
                "generated": True, **fields, "source_domain": "generated", "source_backing": backing,
                "build_unit_id": receipt["build_unit_id"], "build_root": receipt.get("root", "."),
                "workspace_path": artifact["workspace_path"],
                "canonical_artifact_identity": artifact["canonical_identity"],
            }
            rows.append(row)
            if gap := delivery_gap(artifact):
                gaps.append({"path": logical, "reason": gap})
        if exhausted:
            break
    unattributed = [
        {"path": "@generated", "reason": f"generated_source_producer_gap: {text}"}
        for text in top_level_gaps
        if text and text not in attributed_gap_texts
    ]
    deduped_gaps: list[dict[str, str]] = []
    seen_gaps: set[tuple[str, str]] = set()
    for item in (*unattributed, *gaps):
        key = (item["path"], item["reason"])
        if key not in seen_gaps:
            seen_gaps.add(key)
            deduped_gaps.append(item)
    return rows, deduped_gaps, str(accepted["language_build_handoff_sha256"])
