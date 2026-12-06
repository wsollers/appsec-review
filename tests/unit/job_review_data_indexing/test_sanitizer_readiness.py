"""Indexing consumes only the admitted sanitizer build summary, never protected or floating files."""

from pathlib import Path
from types import SimpleNamespace

import pytest

from appsec_review.indexing import products
from appsec_review.jobs.engineering_contracts import SANITIZER_BUILD_HANDOFF_SCHEMA
from appsec_review.jobs.job_review_data_indexing.job import sanitizer_status
from appsec_review.runtime.artifacts import flip_current_symlink, write_instance_status
from appsec_review.storage import atomic_json, file_sha256
from tests.handoff_fixture import write_fixture_handoff


SNAPSHOT = "target-sha256:" + "9" * 64


def publish_sanitizer(tmp_path: Path, *, mutate_summary=None, legacy_only: bool = False):
    run_id = "2026-11-19-san"
    root = tmp_path / run_id
    attempt_id = "attempt_0001"
    lb_sha = "b" * 64
    summary = {
        "schema": SANITIZER_BUILD_HANDOFF_SCHEMA,
        "run_id": run_id,
        "attempt_id": attempt_id,
        "source_fingerprint": SNAPSHOT,
        "flags": ["-fsanitize=address,undefined"],
        "settings": {"required_evidence": "symbol"},
        "upstream": {"language_build_handoff_sha256": lb_sha},
        "units": [{"build_unit_id": "unit-c", "status": "built", "sanitizers": ["address"]}],
        "omitted_units": [{"build_unit_id": "unit-skip", "reason": "unsupported_language"}],
        "not_applicable_units": [],
        "gaps": ["one unit omitted"],
    }
    if mutate_summary is not None:
        mutate_summary(summary)

    inst_dir = root / "jobs" / "job_sanitizer_build" / "default"
    att_dir = inst_dir / attempt_id

    legacy_path = root / "data/jobs/job_sanitizer_build/attempts" / attempt_id / "handoff.json"
    leg_summary = legacy_path.parent / "artifacts/sanitizer-build-handoff.json"
    atomic_json(leg_summary, summary)
    leg_ref = {"path": leg_summary.relative_to(root).as_posix(), "sha256": file_sha256(leg_summary)}
    write_fixture_handoff(root, legacy_path, {
        "run_id": run_id,
        "job_id": "job_sanitizer_build",
        "attempt_id": attempt_id,
        "source_fingerprint": SNAPSHOT,
        "target_snapshot": SNAPSHOT,
        "completion_status": "COMPLETED_WITH_GAPS",
        "upstream_handoff_sha256": {"job_language_build": lb_sha},
        "artifacts": [leg_ref],
        "outputs": {"acceptance.publish_handoff": {"artifact": leg_ref}},
    })
    atomic_json(legacy_path.parent.parent.parent / "latest.json", {
        "handoff_path": legacy_path.relative_to(root).as_posix(),
        "handoff_sha256": file_sha256(legacy_path),
    })

    mod_summary = att_dir / "out" / "sanitizer_build_summary" / "sanitizer-build-handoff.json"
    atomic_json(mod_summary, summary)
    mod_ref = {"path": mod_summary.relative_to(root).as_posix(), "sha256": file_sha256(mod_summary)}
    if legacy_only:
        cur = inst_dir / "current"
        if cur.is_symlink():
            cur.unlink()
    else:
        atomic_json(att_dir / "result.json", {
            "schema": "appsec-review/job-result/1",
            "job_config_sha256": "c" * 64,
            "outputs": {"acceptance.publish_handoff": {"artifact": mod_ref}},
            "artifacts": [mod_ref],
            "gaps": ["one unit omitted"],
        })
        write_instance_status(
            att_dir,
            run_id=run_id,
            job_id="job_sanitizer_build",
            instance="default",
            attempt_id=attempt_id,
            terminal_status="COMPLETED_WITH_GAPS",
            source_fingerprint=SNAPSHOT,
            started_at="2026-04-07T00:00:00Z",
            completed_at="2026-04-07T00:00:01Z",
            duration_ms=1000,
        )
        flip_current_symlink(inst_dir, attempt_id)
    return SimpleNamespace(
        root=root,
        legacy_handoff=legacy_path,
        legacy_summary=leg_summary,
        mod_summary=mod_summary,
        mod_ref=mod_ref,
    )


@pytest.mark.parametrize("mutation", ["run_id", "attempt_id", "source_fingerprint", "schema", "lineage", "duplicate"])
def test_summary_cannot_change_accepted_identity(tmp_path, mutation):
    def corrupt(summary):
        if mutation in {"run_id", "attempt_id", "source_fingerprint", "schema"}:
            summary[mutation] = "wrong"
        elif mutation == "lineage":
            summary["upstream"]["language_build_handoff_sha256"] = "0" * 64
        else:
            summary["omitted_units"].append({"build_unit_id": "unit-c", "reason": "duplicate"})

    case = publish_sanitizer(tmp_path, mutate_summary=corrupt, legacy_only=(mutation == "lineage"))
    with pytest.raises(ValueError, match="sanitizer summary"):
        sanitizer_status(case.root, SNAPSHOT)


def test_summary_tampering_is_not_hidden_as_unavailable(tmp_path):
    case = publish_sanitizer(tmp_path)
    case.mod_summary.write_text("{}", encoding="utf-8")
    with pytest.raises(ValueError, match="integrity mismatch|changed|sanitizer"):
        sanitizer_status(case.root, SNAPSHOT)


def test_handoff_permission_does_not_grant_summary_permission(tmp_path):
    case = publish_sanitizer(tmp_path, legacy_only=True)
    external = case.root / "data/external-summary.json"
    external.write_bytes(case.legacy_summary.read_bytes())
    ext_ref = {"path": external.relative_to(case.root).as_posix(), "sha256": file_sha256(external)}
    write_fixture_handoff(case.root, case.legacy_handoff, {
        "run_id": case.root.name,
        "job_id": "job_sanitizer_build",
        "attempt_id": "attempt_0001",
        "source_fingerprint": SNAPSHOT,
        "target_snapshot": SNAPSHOT,
        "completion_status": "COMPLETED_WITH_GAPS",
        "artifacts": [ext_ref],
        "outputs": {"acceptance.publish_handoff": {"artifact": ext_ref}},
    })
    cur = case.root / "jobs/job_sanitizer_build/default/current"
    if cur.is_symlink():
        cur.unlink()
    atomic_json(case.legacy_handoff.parent.parent.parent / "latest.json", {
        "handoff_path": case.legacy_handoff.relative_to(case.root).as_posix(),
        "handoff_sha256": file_sha256(case.legacy_handoff),
    })
    with pytest.raises(ValueError, match="sanitizer summary is not pinned to its accepted attempt"):
        sanitizer_status(case.root, SNAPSHOT)


def test_disabled_and_unsupplied_ignore_available_pointer_but_pin_survives_pointer_change(tmp_path):
    case = publish_sanitizer(tmp_path)
    disabled = sanitizer_status(case.root, SNAPSHOT, disabled=True)
    assert disabled["status"] == "disabled"
    assert products.sanitizer_readiness(SNAPSHOT, disabled, 10).coverage[0][1] == "unavailable"

    accepted = sanitizer_status(case.root, SNAPSHOT)
    assert accepted["status"] == "accepted"
    derived = products.sanitizer_readiness(SNAPSHOT, accepted, 10)
    assert len(derived.entities) >= 2

    empty_root = tmp_path / "empty_run"
    empty_root.mkdir(parents=True)
    unsupplied = sanitizer_status(empty_root, SNAPSHOT)
    assert unsupplied["status"] == "unavailable"
    assert products.sanitizer_readiness(SNAPSHOT, unsupplied, 10).coverage[0][1] == "unavailable"
