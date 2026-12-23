"""A scope whose database step leaves a link where later steps work is refused, not followed."""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import replace
import os
from pathlib import Path
from types import SimpleNamespace

import pytest

from appsec_review.codeql.runtime import CodeQLImage
from appsec_review.config import load_config
from appsec_review.config.assurance import ComponentReleases, ReviewPolicy
from appsec_review.jobs.job_codeql_analysis import job as mod
from appsec_review.jobs.job_codeql_analysis.planning import SCOPE_SCHEMA, CodeQLScope

pytestmark = pytest.mark.skipif(os.name == "nt", reason="creates POSIX links")

REPO_ROOT = Path(__file__).resolve().parents[3]
IMAGE_ID = "sha256:" + "a" * 64
SCOPE = CodeQLScope(SCOPE_SCHEMA, "scope-py", "python", ("Python",), "none", ".", (), None, None, "e" * 64, False)
SETTINGS = load_config(REPO_ROOT / "appsec-review.toml").job("job_codeql_analysis").typed_settings
SETTINGS = replace(SETTINGS, export_queries=replace(SETTINGS.export_queries, mode="whole_program"))
PROFILE = mod._query_profiles(SETTINGS.languages["python"])[0]
QUERY = f"queries/{PROFILE['query_id']}"


@pytest.fixture
def steps(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Run the database step, then the query and export steps, with stand-in containers.

    ``run(leave)`` calls ``leave`` with the scope folder while the database container would run.
    """
    run_root = tmp_path / "run"
    attempt = run_root / "jobs" / "job_codeql_analysis" / "default" / "attempt_0001"
    attempt.mkdir(parents=True)
    events: list[tuple[str, dict]] = []
    unit = SimpleNamespace(unit_id="execution.scopes", unit_root=attempt, job=SimpleNamespace(
        run_root=run_root, attempt_root=attempt, attempt_id="attempt_0001", metadata_root=tmp_path / "metadata",
        repository_root=REPO_ROOT, source_fingerprint="f" * 64, config=SimpleNamespace(typed_settings=SETTINGS),
        events=SimpleNamespace(write=lambda kind, **fields: events.append((kind, fields))),
        review_policy=ReviewPolicy(releases=ComponentReleases({name: "fixture" for name in (
            "platform", "build_toolchain", "codeql", "codeql_runner", "extractor_python", "export_python")}))))
    image = CodeQLImage("appsec-review/codeql-derived-image/3", "a" * 64, IMAGE_ID, IMAGE_ID, "fixture", IMAGE_ID,
                        "fixture", "1000:1000", "fixture", "fixture", True, "fixture.json")
    monkeypatch.setattr(mod, "_resolve_image", lambda *_a, **_k: (image, b"", b""))
    monkeypatch.setattr(mod, "_scope_runtime_environment", lambda *_a: ("fixture", IMAGE_ID, "1000:1000"))
    monkeypatch.setattr(mod, "_scope_image_value", lambda *_a: {})
    monkeypatch.setattr(mod, "_stage_workspace", lambda *args: args[-1].mkdir(parents=True))
    monkeypatch.setattr(mod, "_execution_artifact", lambda *_a: {"path": "receipt.json"})

    def run(leave: Callable[[Path], None], *, exit_code: int = 0):
        started: list[str] = []

        def execute(_self, action, _arguments, *, scratch_root, database_source=None):
            started.append(action)
            if action == "database":
                (scratch_root / "database").mkdir()
                leave(scratch_root)
            return SimpleNamespace(exit_code=exit_code if action == "database" else 1, timed_out=False,
                                   duration_ms=1, stdout_truncated=False, stderr_truncated=False)

        monkeypatch.setattr(mod.CodeQLExecutor, "execute", execute)
        database = mod._database_isolated(unit, SCOPE, {})
        query = mod._query_one(unit, database, PROFILE)
        export = mod._export_isolated(unit, database)
        return SimpleNamespace(database=database, query=query, export=export, started=started, events=events,
                               scope_root=mod._scope_scratch_root(unit, SCOPE.scope_id))

    return run


@pytest.mark.parametrize("target", ["inside", "outside"])
@pytest.mark.parametrize("name", [
    "queries", QUERY, f"{QUERY}/sarif", f"{QUERY}/query-database", "exports", "export",
    "export-checkpoint.json", "executions", "executions/export", "executions/compile",
    "database-checkpoint.json",
])
def test_link_at_a_later_steps_name_fails_the_scope(steps, tmp_path: Path, name: str, target: str) -> None:
    other = tmp_path / ("run/jobs/other_job" if target == "inside" else "outside")
    kept = [other / folder / "kept" for folder in (
        "sarif", f"{PROFILE['query_id']}/sarif", f"{PROFILE['query_id']}/query-database")]
    for path in kept:
        path.parent.mkdir(parents=True)
        path.write_text("untouched")
    before = sorted(other.rglob("*"))

    def leave(scratch: Path) -> None:
        (scratch / name).parent.mkdir(parents=True, exist_ok=True)
        (scratch / name).symlink_to(other, target_is_directory=True)

    result = steps(leave)

    gap = f"CodeQL database creation left a link or unreadable folder at {name.split('/')[0]}"
    assert (result.database["terminal_status"], result.database["gaps"]) == ("FAILED", [gap])
    assert result.query["gaps"] == [gap, "CodeQL query skipped because database creation failed"]
    assert result.export["export_status"] == "SKIPPED"
    assert result.started == ["database"]
    completed = [fields for kind, fields in result.events if kind == "TOOL_INVOCATION_COMPLETED"]
    assert [(fields["disposition"], fields["gaps"]) for fields in completed] == [("FAILED", [gap])]
    assert not (result.scope_root / "database-checkpoint.json").is_file()
    assert sorted(other.rglob("*")) == before
    assert all(path.read_text() == "untouched" for path in kept)


@pytest.mark.skipif(getattr(os, "geteuid", lambda: 1)() == 0, reason="root can list every folder")
def test_folder_that_cannot_be_searched_for_links_fails_the_scope(steps) -> None:
    def leave(scratch: Path) -> None:
        (scratch / "queries").mkdir()
        (scratch / "queries").chmod(0)

    result = steps(leave)
    (result.scope_root / "queries").chmod(0o700)

    assert result.database["gaps"] == ["CodeQL database creation left a link or unreadable folder at queries"]
    assert result.started == ["database"]


def test_plain_folders_and_links_deeper_down_do_not_fail_the_scope(steps) -> None:
    def leave(scratch: Path) -> None:
        for name in ("executions/compile", "exports", f"{QUERY}/query-database"):
            (scratch / name).mkdir(parents=True)
        # An earlier query step stages its read-only database view with links at this depth.
        (scratch / QUERY / "query-database" / "src.zip").symlink_to("/scratch/database/src.zip")

    result = steps(leave)

    assert (result.database["terminal_status"], result.database["gaps"]) == ("SUCCEEDED", [])
    assert (result.scope_root / "database-checkpoint.json").is_file()
    assert result.started == ["database", "query", "compile"]


def test_failed_build_keeps_its_own_reason(steps, tmp_path: Path) -> None:
    result = steps(lambda scratch: (scratch / "queries").symlink_to(tmp_path), exit_code=2)

    assert result.database["gaps"] == ["CodeQL database creation exited 2"]
    assert result.started == ["database"]
