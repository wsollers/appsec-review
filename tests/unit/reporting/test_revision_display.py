"""Reports name a commit, a changelist and a file fingerprint as what they are."""
from __future__ import annotations

import json
from pathlib import Path
import re
from typing import Any

import pytest

from appsec_review.reporting.revision_display import revision_display, revision_from_fields, run_revision
from appsec_review.reporting.suite import render_report_suite
from appsec_review.reporting.suite._run_extractor import (
    extract_findings_bundle,
    extract_lean_bundle,
    extract_single_run,
)

COMMIT = "0123456789" * 4
FINGERPRINT = "fedcba98" * 8


def _write(path: Path, document: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(document), encoding="utf-8")


def _run(tmp_path: Path, **run_fields: Any) -> Path:
    run_root = tmp_path / "runs" / "2026-01-02-0001"
    _write(run_root / "run.json", {
        "schema": "appsec-review/run-metadata/1",
        "run_id": run_root.name,
        "source_fingerprint": FINGERPRINT,
        **run_fields,
    })
    _write(run_root / "data" / "configuration" / "resolved.json", {"target": {"path": "/srv/sample-app"}})
    return run_root


def _perforce(changelist: Any = 42) -> dict[str, Any]:
    return {"kind": "perforce", "port": "perforce.example:1666", "depot_path": "//sample/main/...",
            "changelist": changelist}


def _acquired(run_root: Path, **components: dict[str, Any]) -> None:
    instance = run_root / "jobs" / "job_target_acquisition" / "default"
    attempt = instance / "attempt_0001"
    _write(attempt / "status.json", {
        "schema": "appsec-review/instance-status/1",
        "job_id": "job_target_acquisition",
        "instance": "default",
        "terminal_status": "SUCCEEDED",
    })
    _write(attempt / "out" / "target_acquisition_system_manifest" / "system.json", {
        "schema": "appsec-review/target-system-acquisition/1",
        "identity": {name: {"identity": identity} for name, identity in components.items()},
    })
    (instance / "current").symlink_to("attempt_0001")


def _displayed(run_root: Path):
    run_doc = json.loads((run_root / "run.json").read_text(encoding="utf-8"))
    return run_revision(run_root, run_doc=run_doc, config={})


def test_git_run_shows_its_commit_and_keeps_the_fingerprint_apart(tmp_path: Path) -> None:
    shown = _displayed(_run(tmp_path, target_git_sha=COMMIT))
    assert (shown.kind, shown.text, shown.commit, shown.fingerprint) == (
        "git", "Commit 012345678901", COMMIT, FINGERPRINT,
    )


@pytest.mark.parametrize("legacy", [{}, {"target_git_sha": "none"}, {"target_git_sha": None}],
                         ids=["absent", "none-text", "null"])
def test_run_without_a_commit_shows_a_file_fingerprint(tmp_path: Path, legacy: dict[str, Any]) -> None:
    shown = _displayed(_run(tmp_path, **legacy))
    assert (shown.kind, shown.text, shown.commit) == ("fingerprint", "File fingerprint fedcba98fedc", None)


def test_perforce_run_shows_its_changelist_only(tmp_path: Path) -> None:
    run_root = _run(tmp_path)
    _acquired(run_root, app=_perforce(), lib=_perforce())
    shown = _displayed(run_root)
    assert (shown.kind, shown.text, shown.commit, shown.changelist) == ("perforce", "changelist 42", None, 42)
    assert "example" not in json.dumps(shown.report_fields())


@pytest.mark.parametrize("other", [_perforce(43), _perforce(True), _perforce("42"), {"kind": "git", "commit": COMMIT}],
                         ids=["differs", "bool", "text", "git"])
def test_components_without_one_shared_changelist_show_the_fingerprint(tmp_path: Path, other: dict[str, Any]) -> None:
    run_root = _run(tmp_path)
    _acquired(run_root, app=_perforce(), lib=other)
    assert _displayed(run_root).kind == "fingerprint"


@pytest.mark.parametrize("value", [FINGERPRINT, COMMIT[:12], COMMIT.replace("0", "A"), COMMIT + "\n", "main"],
                         ids=["the-fingerprint", "short", "uppercase", "newline", "branch"])
def test_only_a_full_commit_that_is_not_the_fingerprint_counts_as_one(value: str) -> None:
    assert revision_display(commit=value, fingerprint=FINGERPRINT).kind == "fingerprint"


def test_nothing_recorded_is_unknown() -> None:
    shown = revision_from_fields({"target_commit": "", "target_sha": "none"})
    assert (shown.kind, shown.text, shown.commit) == ("unknown", "Revision not recorded", None)


@pytest.mark.parametrize("kind", ["git", "perforce", "fingerprint"])
def test_report_data_and_pages_label_the_revision(tmp_path: Path, kind: str) -> None:
    run_root = _run(tmp_path, **({"target_git_sha": COMMIT} if kind == "git" else {}))
    if kind == "perforce":
        _acquired(run_root, app=_perforce())
    commit = COMMIT if kind == "git" else None
    text = {"git": "Commit 012345678901", "perforce": "changelist 42",
            "fingerprint": "File fingerprint fedcba98fedc"}[kind]

    summaries = [
        extract_single_run(run_root)["section_1"],
        extract_findings_bundle(run_root)["summary"],
        extract_lean_bundle(run_root)["summary"],
    ]
    for summary in summaries:
        assert summary["target_commit"] == commit
        assert summary["target_fingerprint"] == FINGERPRINT
        assert (summary["target_revision_kind"], summary["target_revision"]) == (kind, text)
    assert summaries[-1]["target_git_sha"] == (commit or "")

    pages = {key: entry["html"] for key, entry in render_report_suite(run_root)["artifacts"].items()}
    for key in ("metrics", "dev", "perf", "model"):
        assert text in pages[key], key
    label = {"git": "Commit", "perforce": "Perforce", "fingerprint": "File fingerprint"}[kind]
    assert f'<span class="hpill">{label}: ' in pages["lean"]
    if kind != "git":
        for key, page in pages.items():
            assert not re.search(r"(?i)\b(commit|sha)\b\W{0,40}" + FINGERPRINT[:10], page), key
            assert "@ " + FINGERPRINT[:10] not in page, key
