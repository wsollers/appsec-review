"""Real declared producers, immutable completed attempts, and debug-symbol payload reads."""
from __future__ import annotations

from dataclasses import asdict, replace
import hashlib

import pytest

from appsec_review.debug_symbols.contract import SourceSpan
from appsec_review.jobs.job_artifact_indexing import canonical_artifact_identity
from appsec_review.jobs.job_artifact_indexing.job import ARTIFACT_CATALOG, ARTIFACT_INDEX_SUMMARY
from appsec_review.jobs.job_debug_symbol_indexing.job import (
    CONSUMES,
    DEBUG_SYMBOL_SUMMARY,
    DEBUG_RAW_ARTIFACT_REFS,
    DEBUG_TARGET_DECISION,
    _Sources,
    _accepted_inputs,
    load_accepted_debug_symbols,
)
from appsec_review.jobs.job_language_build.job import LANGUAGE_BUILD_RECEIPTS
from appsec_review.jobs.job_review_data_indexing.job import CONSUMES as REVIEW_DATA_CONSUMES
from appsec_review.jobs.job_target_catalog.job import SOURCE_FILES
from appsec_review.retrieval import INDEX_SCHEMA, IndexBuilder, IndexIdentity
from appsec_review.indexing.store import accepted_handoff
from appsec_review.runtime.artifacts import resolve_artifact_inputs
from appsec_review.storage import atomic_json, file_sha256
from tests.handoff_fixture import write_fixture_handoff
from tests.unit.job_debug_symbol_indexing.support import (
    ELF,
    SNAPSHOT,
    artifact,
    build_job,
    catalog_shard,
    extractor,
    job_context,
    manifest,
    ref,
    source_shard,
    unit,
)

CONTENT = b"int main() { return 0; }\n"


def publish(context, job_id, outputs, artifacts=(), *, snapshot=SNAPSHOT):
    root = context.run_root
    attempt = root / "jobs" / job_id / "default" / "attempt_0001"
    write_fixture_handoff(
        root,
        attempt / "handoff.json",
        {
            "job_id": job_id,
            "outputs": outputs,
            "artifacts": list(artifacts),
        },
        target_snapshot=snapshot,
    )
    accepted = accepted_handoff(root, job_id)
    assert accepted is not None
    return accepted.sha256


def prepared(tmp_path, *, build_status=None):
    context = replace(job_context(tmp_path), evidence_target_snapshot=SNAPSHOT)
    root = context.run_root
    binary = artifact(root, "bin/program", ELF)
    language_pin = None
    if build_status is not None:
        binary["reference"]["artifact_origin"] = "build"
        binary["artifact_identity"] = canonical_artifact_identity(
            SNAPSHOT, "unit-1", binary["reference"]
        ).value
        binary["reference"]["canonical_identity"] = binary["artifact_identity"]
        receipt = {
            "build_unit_id": "unit-1",
            "build_outcome": "built",
            "terminal_status": build_status,
            "source_fingerprint": SNAPSHOT,
            "artifacts": [binary["reference"]],
            "image": {"image_id": "sha256:" + "d" * 64, "user": "10001:10001"},
            "gaps": ["provenance unavailable"] if build_status == "COMPLETED_WITH_GAPS" else [],
        }
        path = (
            root
            / "jobs/job_language_build/default/attempt_0001/out/language_build_receipts/accepted-language-builds.json"
        )
        atomic_json(
            path,
            {
                "schema": "appsec-review/language-build-handoff/2",
                "source_fingerprint": SNAPSHOT,
                "receipts": [receipt],
            },
        )
        language_pin = publish(
            context,
            "job_language_build",
            {"acceptance.publish_handoff": {"artifact": ref(root, path)}},
            [ref(root, path)],
        )
    source = replace(
        source_shard(root, CONTENT),
        producer={"job": "job_target_catalog", "unit": "retrieval_indexes.build_path_index"},
    )
    catalog = replace(catalog_shard(root, [binary]), producer={"job": "job_artifact_indexing"})
    source_indexes = [source]
    source_outputs = {
        "retrieval_indexes.build_path_index": {
            "artifact": ref(root, root / source.relative_path),
            "index_identity": asdict(source),
        }
    }
    for name, task in (
        ("analysis", "retrieval_indexes.build_symbol_index"),
        ("components", "retrieval_indexes.build_component_index"),
        ("documents", "retrieval_indexes.build_target_documents"),
        ("build", "publish_catalog.publish_handoff"),
    ):
        path = root / "data" / "indices" / name / "catalog.sqlite"
        builder = IndexBuilder(path, name=name, fingerprint="b" * 64, target_snapshot=SNAPSHOT)
        builder.add_coverage("fixture", "complete")
        identity = IndexIdentity(
            name,
            INDEX_SCHEMA,
            builder.build(),
            "b" * 64,
            path.relative_to(root).as_posix(),
            {"job": "job_target_catalog", "unit": task},
        )
        source_indexes.append(identity)
        source_outputs[task] = {
            "artifact": ref(root, path),
            "index_identity": asdict(identity),
        }
    source_manifest = manifest(root, source_indexes, name="source.json")
    source_outputs["publish_catalog.publish_handoff"]["index_manifest"] = source_manifest
    source_pin = publish(context, "job_target_catalog", source_outputs)
    upstream = manifest(root, [source, catalog])
    summary = (
        root
        / "jobs/job_artifact_indexing/default/attempt_0001/out/artifact_index_summary/accepted-index.json"
    )
    atomic_json(
        summary,
        {
            "schema": "appsec-review/artifact-indexing/1",
            "source_fingerprint": SNAPSHOT,
            "target_artifacts": [] if language_pin else [binary["reference"]],
            "language_build_handoff_sha256": language_pin,
            "index_manifest": upstream,
            "gaps": [],
        },
    )
    artifact_pin = publish(
        context,
        "job_artifact_indexing",
        {"acceptance.publish_handoff": {"artifact": ref(root, summary), "index_manifest": upstream}},
        [ref(root, summary), ref(root, root / catalog.relative_path)],
    )
    pins = {
        "job_target_catalog": source_pin,
        "job_artifact_indexing": artifact_pin,
        **({"job_language_build": language_pin} if language_pin else {}),
    }
    decision = {"upstream_manifest": upstream, "settings": context.config.settings}
    return context, decision, source, catalog, pins


def test_source_and_catalog_reads_require_exact_payloads_and_record_actual_receipts(tmp_path):
    context, decision, source, catalog, _ = prepared(tmp_path)
    consumed_names = {item.name for item in CONSUMES}
    assert {"source_files", "artifact_catalog", "artifact_index_summary"} <= consumed_names

    selected = _accepted_inputs(unit(context, "decide.target"), context.config.settings)
    sources = _Sources(unit(context, "extract.clang_dwarf"), decision)
    location, gap = sources.resolve(
        SourceSpan("src/main.cc", 1, 0, hashlib.sha256(CONTENT).hexdigest(), "sha256")
    )
    assert gap is None and location["path"] == "src/main.cc" and selected["artifacts"]

    source_inputs = resolve_artifact_inputs(context.run_root, SOURCE_FILES)
    catalog_inputs = resolve_artifact_inputs(context.run_root, ARTIFACT_CATALOG)
    summary_inputs = resolve_artifact_inputs(context.run_root, ARTIFACT_INDEX_SUMMARY)
    assert any(file_sha256(item.path) == source.sha256 for item in source_inputs)
    assert any(file_sha256(item.path) == catalog.sha256 for item in catalog_inputs)
    assert summary_inputs


@pytest.mark.parametrize("status", ["SUCCEEDED", "COMPLETED_WITH_GAPS"])
def test_real_accepted_built_receipt_retains_exact_image_and_payload_receipt(tmp_path, status):
    context, _, _, _, pins = prepared(tmp_path, build_status=status)
    selected = _accepted_inputs(unit(context, "decide.target"), context.config.settings)
    built_artifact, = selected["artifacts"]
    assert built_artifact["build_image"] == {"image_id": "sha256:" + "d" * 64, "user": "10001:10001"}
    assert built_artifact["reference"]["canonical_identity"] == built_artifact["artifact_identity"]
    receipts = resolve_artifact_inputs(context.run_root, LANGUAGE_BUILD_RECEIPTS)
    assert receipts
    assert selected["language_build_handoff_sha256"] == pins["job_language_build"]


@pytest.mark.parametrize("defect", ["missing-manifest", "corrupt-manifest", "wrong-snapshot", "changed-bytes"])
def test_source_payload_refuses_missing_or_changed_admission(tmp_path, defect):
    context, decision, source, _, _ = prepared(tmp_path)
    if defect == "missing-manifest":
        (context.run_root / decision["upstream_manifest"]["path"]).unlink()
    elif defect == "corrupt-manifest":
        (context.run_root / decision["upstream_manifest"]["path"]).write_text("{}", encoding="utf-8")
    elif defect == "wrong-snapshot":
        context = replace(context, source_fingerprint="f" * 64)
    else:
        path = context.run_root / source.relative_path
        path.chmod(0o644)
        path.write_bytes(path.read_bytes() + b"changed")
    with pytest.raises((ValueError, OSError)):
        sources = _Sources(unit(context, "extract.clang_dwarf"), decision)
        sources.resolve(SourceSpan("src/main.cc", 1, 0, hashlib.sha256(CONTENT).hexdigest(), "sha256"))


def test_debug_loader_observes_only_its_declared_summary_decision_and_raw_evidence(tmp_path):
    context, _, _, _, _ = prepared(tmp_path)
    job = build_job(extractor=extractor())
    outputs = {}
    for item in job.units:
        outputs[item.unit_id] = item.handler(unit(context, item.unit_id, outputs))
    refs = [ref(context.run_root, path) for path in (context.attempt_root / "out").rglob("*.json")]
    refs += [
        ref(context.run_root, context.run_root / item["relative_path"])
        for item in outputs["extract.clang_dwarf"]["indexes"]
    ]
    publish(context, job.job_id, outputs, refs)
    result = load_accepted_debug_symbols(context.run_root)
    assert result["record_count"] == 3
    review_consumed = {(item.job, item.name) for item in REVIEW_DATA_CONSUMES}
    assert (job.job_id, DEBUG_SYMBOL_SUMMARY.name) in review_consumed or (
        job.job_id,
        "normalized_symbols",
    ) in review_consumed
    assert resolve_artifact_inputs(context.run_root, DEBUG_SYMBOL_SUMMARY)
    assert resolve_artifact_inputs(context.run_root, DEBUG_TARGET_DECISION)
    assert resolve_artifact_inputs(context.run_root, DEBUG_RAW_ARTIFACT_REFS)
