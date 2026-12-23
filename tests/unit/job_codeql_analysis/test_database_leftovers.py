"""Steps after a scope's database step accept only what our own steps wrote."""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import replace
import json
import os
from pathlib import Path
from types import SimpleNamespace

import pytest

from appsec_review.codeql.runtime import CodeQLImage
from appsec_review.config import load_config
from appsec_review.config.assurance import ComponentReleases, ReviewPolicy
from appsec_review.container_runtime.output_files import write_output_json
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
LATER_NAMES = (".codeql-home", "database-checkpoint.json", "export", "export-checkpoint.json", "exports", "queries",
               "executions/export")


class WorkerDied(BaseException):
    """Ends a step the way a killed worker does: nothing after it runs."""


def refusal(name: str) -> str:
    return f"CodeQL database creation left an entry at {name.split('/')[0]}, which only later steps may write"


def contents(root: Path) -> dict[str, bytes | str | None]:
    return {path.relative_to(root).as_posix(): os.readlink(path) if path.is_symlink() else
            path.read_bytes() if path.is_file() else None for path in sorted(root.rglob("*"))}


@pytest.fixture
def steps(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Run the database step, then the query and export steps, with stand-in containers.

    ``run(leave)`` calls ``leave`` with the scope folder while the database container would run. Each
    call is one try of the same job attempt, so a second call works in the first one's folders.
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
            "platform", "build_toolchain", "codeql", "codeql_runner", "extractor_python", "query_python_default",
            "export_python")}))))
    image = CodeQLImage("appsec-review/codeql-derived-image/3", "a" * 64, IMAGE_ID, IMAGE_ID, "fixture", IMAGE_ID,
                        "fixture", "1000:1000", "fixture", "fixture", True, "fixture.json")
    monkeypatch.setattr(mod, "_resolve_image", lambda *_a, **_k: (image, b"", b""))
    monkeypatch.setattr(mod, "_scope_runtime_environment", lambda *_a: ("fixture", IMAGE_ID, "1000:1000"))
    monkeypatch.setattr(mod, "_scope_image_value", lambda *_a: {})
    monkeypatch.setattr(mod, "_stage_workspace", lambda *args: args[-1].mkdir(parents=True))

    scope_root = mod._scope_scratch_root(unit, SCOPE.scope_id)

    def run(leave: Callable[[Path], None] = lambda _scratch: None, *, exit_code: int = 0,
            dies_in: str | None = None):
        started: list[str] = []
        events.clear()

        def execute(_self, action, _arguments, *, scratch_root, database_source=None):
            started.append(action)
            if action == "database":
                (scratch_root / "database").mkdir()
                leave(scratch_root)
            if action == "query":
                (scratch_root / "sarif").mkdir()
                (scratch_root / "sarif" / "results.sarif").write_text(json.dumps({
                    "version": "2.1.0", "runs": [{"tool": {"driver": {"name": "CodeQL"}}, "results": []}]}))
            if action == dies_in:
                raise WorkerDied
            write_output_json(scratch_root, f"executions/{action}/receipt.json", {"action": action})
            return SimpleNamespace(exit_code={"database": exit_code, "query": 0}.get(action, 1), timed_out=False,
                                   duration_ms=1, stdout_truncated=False, stderr_truncated=False)

        monkeypatch.setattr(mod.CodeQLExecutor, "execute", execute)
        try:
            database = mod._database_isolated(unit, SCOPE, {})
            after_database = contents(scope_root)
            query = mod._query_one(unit, database, PROFILE)
            export = mod._export_isolated(unit, database)
        except WorkerDied:
            return None
        return SimpleNamespace(database=database, query=query, export=export, started=started, events=list(events),
                               scope_root=scope_root, after_database=after_database)

    run.scope_root = scope_root
    run.run_root = run_root
    yield run
    for path in tmp_path.rglob("*"):
        if path.is_dir() and not path.is_symlink():
            path.chmod(0o700)


@pytest.mark.parametrize("target", ["inside", "outside"])
@pytest.mark.parametrize("name", [
    "queries", QUERY, f"{QUERY}/sarif", f"{QUERY}/query-database", "exports", "export",
    "export-checkpoint.json", "executions/export", "executions/compile",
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

    gap = refusal(name)
    assert (result.database["terminal_status"], result.database["gaps"]) == ("FAILED", [gap])
    assert result.query["gaps"] == [gap, "CodeQL query skipped because database creation failed"]
    assert result.export["export_status"] == "SKIPPED"
    assert result.started == ["database"]
    completed = [fields for kind, fields in result.events if kind == "TOOL_INVOCATION_COMPLETED"]
    assert [(fields["disposition"], fields["gaps"]) for fields in completed] == [("FAILED", [gap])]
    assert not (result.scope_root / "database-checkpoint.json").is_file()
    assert sorted(other.rglob("*")) == before
    assert all(path.read_text() == "untouched" for path in kept)


@pytest.mark.parametrize("kind", ["file", "folder"])
@pytest.mark.parametrize("name", LATER_NAMES)
def test_file_or_folder_at_a_later_steps_name_fails_the_scope(steps, name: str, kind: str) -> None:
    def leave(scratch: Path) -> None:
        (scratch / name).parent.mkdir(exist_ok=True)
        (scratch / name).write_text("{}") if kind == "file" else (scratch / name).mkdir()

    result = steps(leave)

    assert (result.database["terminal_status"], result.database["gaps"]) == ("FAILED", [refusal(name)])
    assert result.started == ["database"]


def test_other_leftovers_are_removed_before_later_steps_start(steps, tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "kept").write_text("untouched")
    outside.chmod(0o500)

    def leave(scratch: Path) -> None:
        (scratch / "codeql-workspace.yml").write_text("provide: []")
        (scratch / "build" / "modules").mkdir(parents=True)
        (scratch / "build" / "modules" / "one.o").write_text("object")
        (scratch / "build" / "link").symlink_to(outside, target_is_directory=True)
        (scratch / "build" / "modules").chmod(0o500)
        (scratch / "link").symlink_to(outside, target_is_directory=True)
        (scratch / ".codeql-cache" / "gradle").mkdir(parents=True)

    result = steps(leave)

    assert (result.database["terminal_status"], result.database["gaps"]) == ("SUCCEEDED", [])
    assert {name.split("/")[0] for name in result.after_database} == {
        ".codeql-cache", "database-checkpoint.json", "executions", "image.json"}
    assert result.started == ["database", "query", "compile"]
    assert contents(outside) == {"kept": b"untouched"} and outside.stat().st_mode & 0o777 == 0o500


def test_resumed_scope_reuses_what_our_own_steps_wrote(steps) -> None:
    assert steps(dies_in="compile") is None
    before = contents(steps.scope_root)
    assert {"database-checkpoint.json", f"{QUERY}/query-checkpoint.json"} <= set(before)

    resumed = steps()

    assert (resumed.database["database_reused"], resumed.query["query_reused"]) == (True, True)
    assert (resumed.query["terminal_status"], resumed.query["gaps"]) == ("SUCCEEDED", [])
    assert resumed.after_database == before
    assert resumed.started == ["compile"]


@pytest.mark.parametrize("first", [{"dies_in": "database"}, {"exit_code": 2}], ids=["died", "failed"])
def test_retry_after_an_unfinished_database_step_starts_clean(steps, first: dict) -> None:
    def leave(scratch: Path) -> None:
        for name in LATER_NAMES:
            (scratch / name).mkdir(parents=True)
        (scratch / "other").write_text("left")

    steps(leave, **first)
    seen: list[set[str]] = []
    result = steps(lambda scratch: seen.append({path.name for path in scratch.iterdir()}))

    assert seen == [{"database", "image.json", "workspace"}]
    assert (result.database["terminal_status"], result.database["database_reused"]) == ("SUCCEEDED", False)
    assert result.started == ["database", "query", "compile"]


def test_checkpoints_without_a_published_database_are_not_reused(steps) -> None:
    (steps.run_root / steps().database["database_dir"]).rmdir()

    result = steps()

    assert (result.database["terminal_status"], result.database["database_reused"]) == ("SUCCEEDED", False)
    assert (result.query["terminal_status"], result.query["query_reused"]) == ("SUCCEEDED", False)
    assert result.started == ["database", "query", "compile"]


def test_failed_build_keeps_its_own_reason(steps, tmp_path: Path) -> None:
    result = steps(lambda scratch: (scratch / "queries").symlink_to(tmp_path), exit_code=2)

    assert result.database["gaps"] == ["CodeQL database creation exited 2"]
    assert result.started == ["database"]
