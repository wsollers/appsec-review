"""A failed step on C# source is a named gap; a failed C# build replay falls back to source-only extraction."""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import asdict, replace
import functools
import hashlib
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from appsec_review.codeql import query_policy, query_runner, source_only_runner, windows_runtime
from appsec_review.codeql.runtime import CodeQLExecutor, CodeQLImage
from appsec_review.config.assurance import ComponentReleases, ReviewPolicy
from appsec_review.graph.contract import EXPORT_SCHEMA
from appsec_review.jobs.job_codeql_analysis import job as mod
from appsec_review.jobs.job_codeql_analysis.planning import build_codeql_plan
from appsec_review.runtime import execution_safety as safety
from appsec_review.storage import atomic_json, file_sha256
from appsec_review.storage.shared import reference
from tests.codeql_database_support import archive_workspace, record_query_selection, write_source_archive
from tests.unit.job_codeql_analysis.test_coverage_closure import _execute_publish, _fixture
from tests.unit.job_codeql_analysis.test_csharp_source_only import (
    AVAILABLE, DOTNET, ROOT, SETTINGS, UNBUILT, WINDOWS, _database_step,
)
from tests.unit.job_codeql_analysis.test_planning import IMAGE, _receipt

LINUX_IMAGE = CodeQLImage("appsec-review/codeql-derived-image/3", "a" * 64, IMAGE, IMAGE, "fixture", IMAGE,
                          "fixture", "1000:1000", "fixture", "fixture", True, "fixture.json")
RECEIPT = {"schema": "appsec-review/codeql-execution/2"}


@contextmanager
def _safety(monkeypatch):
    """Execution safety is on, as in a review; the yielded list holds what it was asked to stop for."""
    failures: list[str] = []

    def request(_self, command, **fields):
        if command == "failure":
            failures.append(fields["action"])
        return {"ok": True, **({"permit": "permit"} if command == "admit" else {})}

    monkeypatch.setattr(safety.SafetyClient, "request", request)
    policy = safety.policy("00000000-0000-0000-0000-000000000001",
                           {"source_commit": "a" * 40, "target_commit": "b" * 40, "configuration": {}})
    with safety.safety_scope(policy):
        yield failures


def _write_results(root: Path) -> None:
    atomic_json(root / "sarif/results.sarif", {"version": "2.1.0", "runs": [{"results": []}]})
    record_query_selection(root)


def _queries(tmp_path: Path, monkeypatch, platform: str, outcomes: dict[str, int | None]):
    """A finished source-only database and a container that answers each query set with its outcome."""
    windows = platform == "windows"
    settings = replace(SETTINGS, windows_analysis=WINDOWS) if windows else SETTINGS
    image = (windows_runtime.windows_image(settings, releases={}, repository_root=ROOT) if windows else LINUX_IMAGE)
    unit, scope, root, _used = _database_step(tmp_path, monkeypatch, settings, image)
    profiles = {item["query_id"]: item for item in mod._query_profiles(settings.languages["csharp"])}

    def query_root(argv) -> tuple[Path, int | None]:
        for query_id, profile in profiles.items():
            if str(profile["query_suite"]) in " ".join(argv):
                return root / "queries" / query_id, outcomes[query_id]
        raise AssertionError(argv)

    if windows:
        class Client:
            def __init__(self, *_a) -> None:
                self.deadline, self.command = 0.0, ()

            def verify_daemon_and_image(self) -> str:
                return WINDOWS.docker_image_id

            def checked(self, *arguments, **_k) -> bytes:
                if arguments[0] == "create":
                    self.command = arguments
                return b"e" * 64

            def stream_out(self, *_a) -> None:
                raise RuntimeError("no timings")

        def collect(_client, _id, action, _argv, scratch) -> None:
            if action == "database":
                (scratch / "database").mkdir()
                write_source_archive(scratch / "database", ("Loose/Tool.cs",))
            else:
                _write_results(scratch)

        for name, value in {
                "_WindowsDockerClient": Client, "_send": lambda *_a: None, "_logs": lambda *_a: (b"", b""),
                "_wait": lambda client, *_a: 0 if "database" in client.command else query_root(client.command)[1],
                "_collect": collect, "_remove": lambda *_a, **_k: None}.items():
            monkeypatch.setattr(windows_runtime, name, value)
    else:
        def docker(argv, _timeout):
            if argv[:3] == ("docker", "image", "inspect"):
                return 0, (IMAGE + "\n").encode(), b"", False
            if argv[:3] == ("docker", "container", "inspect"):
                return 1, b"", f"Error: No such container: {argv[3]}".encode(), False
            if argv[:3] == ("docker", "volume", "inspect"):
                return 0, b"2026-01-01T00:00:00Z\n", b"", False
            if any(value.endswith(source_only_runner.STAGED_NAME) for value in argv):
                (root / "database-export").mkdir()
                write_source_archive(root / "database-export", ("Loose/Tool.cs",))
            elif any(value.endswith(query_runner.STAGED_NAME) for value in argv):
                target, code = query_root(argv)
                if code == 0:
                    _write_results(target)
                return (124 if code is None else code), b"", b"", code is None
            return 0, b"", b"", False

        monkeypatch.setattr(mod, "CodeQLExecutor", functools.partial(CodeQLExecutor, runner=docker))
    database = mod._database_one(unit, scope, {scope.scope_id: AVAILABLE})
    assert database["terminal_status"] == "SUCCEEDED"
    return unit, scope, database, profiles


@pytest.mark.parametrize("platform", ["linux", "windows"])
@pytest.mark.parametrize(("code", "outcome"), [(2, "failed"), (None, "timed out")], ids=["failed", "timed_out"])
def test_a_failed_query_set_on_source_only_csharp_is_a_named_gap_and_the_others_finish(
        tmp_path: Path, monkeypatch, platform, code, outcome) -> None:
    others = {item["query_id"]: 0 for item in mod._query_profiles(SETTINGS.languages["csharp"])}
    assert len(others) > 1
    with _safety(monkeypatch) as stopped:
        unit, scope, database, profiles = _queries(tmp_path, monkeypatch, platform, {**others, "default": code})
        results = {query_id: mod._query_one(unit, database, profile) for query_id, profile in profiles.items()}

    assert stopped == []
    bad = results.pop("default")
    assert bad["terminal_status"] == "FAILED"
    [gap] = [gap for gap in bad["gaps"] if "for that query set" in gap]
    assert gap == (f"csharp: query set default ({profiles['default']['query_suite']}) {outcome} on source-only scope "
                   f"{scope.scope_id}; its 1 C# file(s) were not assessed for that query set")
    assert {item["terminal_status"] for item in results.values()} == {"SUCCEEDED"}


@pytest.mark.parametrize("case", ["container_not_started", "other_language", "built_csharp"])
def test_other_failed_queries_still_stop_the_review(tmp_path: Path, monkeypatch, case) -> None:
    with _safety(monkeypatch) as stopped:
        code = 125 if case == "container_not_started" else 2
        unit, scope, database, profiles = _queries(
            tmp_path, monkeypatch, "linux",
            {item["query_id"]: code for item in mod._query_profiles(SETTINGS.languages["csharp"])})
        profile = profiles["default"]
        if case == "container_not_started":
            mod._query_one(unit, database, profile)
        else:
            changed = ({"language": "python", "source_languages": ("Python",)} if case == "other_language" else
                       {"mode": "manual", "build_unit_id": "built", "build_receipt_fingerprint": "fp",
                        "commands_permitted": True})
            monkeypatch.setattr(mod, "_resolve_scope_database_dir", lambda *_a: (
                unit.job.run_root / database["database_dir"]))
            with pytest.raises(safety.ReviewStopped):
                mod._query_one(unit, {**database, "scope": {**asdict(scope), **changed}}, profile)
    assert "codeql.query" in stopped


REPLAYS = {"exited": ("build replay exited 2", 2), "timed_out": ("build replay timed out", None),
           "captured_nothing": ("build replay captured no source file", 0)}


def _review(tmp_path: Path, monkeypatch, *, paths=("Built/A.cs",), receipts=(("built", "Built"),), replays=None,
            source_code=0, fallback=True, runtime=AVAILABLE):
    """A run whose C# builds replay as told; returns it with the container actions it started."""
    unit, _plan = _fixture(tmp_path, paths=paths)
    settings = unit.job.config.typed_settings
    unit.job.config.typed_settings = settings = replace(
        settings, csharp_source_fallback=fallback, export_queries=replace(settings.export_queries, enabled=False))
    files = [{"path": path, "sha256": file_sha256(unit.job.target_root / path), "size_bytes": 1} for path in paths]
    accepted = {unit_id: _receipt(unit_id, "dotnet", root=root) for unit_id, root in receipts}
    for receipt in accepted.values():
        receipt["image"] = {"image_tag": "fixture:1", "user": "10001:10001", **receipt["image"]}
    plan = build_codeql_plan(
        source_fingerprint=unit.job.source_fingerprint, files=files, receipts=tuple(accepted.values()),
        supported_extractors=("csharp",), source_image_id=settings.source_image_id,
        csharp_source_fallback=runtime if fallback else None)
    path = unit.job.attempt_root / "out/codeql_plan_and_summary/plan.json"
    atomic_json(path, plan.as_dict())
    unit._stored["plan.inventory"] = {**unit._stored["plan.inventory"], "plan": reference(unit.job.run_root, path)}
    built = {scope.scope_id: scope.build_unit_id for scope in plan.scopes if scope.mode == "manual"}
    databases: list[tuple[str, list[str]]] = []

    class Engine:
        def __init__(self, **_kwargs) -> None:
            pass

        def execute(self, action, argv, *, scratch_root, database_source=None, failure_is_gap=False):
            code = 0
            if action == "database":
                workspace = scratch_root / "workspace"
                manual = argv[argv.index("--mode") + 1] == "manual"
                code = replays[built[scratch_root.name]] if manual else source_code
                databases.append(("manual" if manual else "none", sorted(
                    item.relative_to(workspace).as_posix() for item in workspace.rglob("*.cs"))))
                if code == 0:
                    (scratch_root / "database").mkdir()
                    if manual and replays.get("captures", True) is False:
                        write_source_archive(scratch_root / "database", ())
                    else:
                        archive_workspace(scratch_root)
            else:
                _write_results(scratch_root)
            atomic_json(scratch_root / f"executions/{action}/receipt.json", {**RECEIPT, "action": action})
            return SimpleNamespace(exit_code=-1 if code is None else code, timed_out=code is None, duration_ms=1,
                                   stdout_truncated=False, stderr_truncated=False)

    def stage(_unit, scope, _receipt_value, workspace):
        for item in scope.files:
            (workspace / item["path"]).parent.mkdir(parents=True, exist_ok=True)
            (workspace / item["path"]).write_bytes((unit.job.target_root / item["path"]).read_bytes())

    for name, value in {
            "CodeQLExecutor": Engine, "_stage_workspace": stage, "_receipt_map": lambda _unit: accepted,
            "_accepted_replay": lambda *_a: {"commands": []}, "_csharp_source_runtime": lambda *_a: runtime,
            "_resolve_image": lambda *_a, **_k: (replace(LINUX_IMAGE, runtime_user="10001:10001"), b"", b""),
            "_make_workspace_accessible": lambda *_a, **_k: None}.items():
        monkeypatch.setattr(mod, name, value)
    return unit, plan, databases


@pytest.mark.parametrize("replay", REPLAYS)
def test_a_failed_build_replay_is_followed_by_a_source_only_scope_of_its_files(
        tmp_path: Path, monkeypatch, replay) -> None:
    reason, code = REPLAYS[replay]
    with _safety(monkeypatch) as stopped:
        unit, plan, databases = _review(tmp_path, monkeypatch, replays={"built": code, "captures": code != 0})
        output, published = _execute_publish(unit)

    [built] = plan.scopes
    assert stopped == [] and databases == [("manual", ["Built/A.cs"]), ("none", ["Built/A.cs"])]
    [fallback] = output["source_fallbacks"]
    assert (fallback["reasons"], fallback["replaced_scope_ids"], fallback["file_count"], fallback["image"]) == (
        [{"reason": reason, "files": 1}], [built.scope_id], 1, DOTNET)
    assert {item["scope"]["scope_id"]: item["terminal_status"] for item in output["databases"]} == {
        built.scope_id: "FAILED", fallback["scope_id"]: "SUCCEEDED"}
    assert any(reason in gap and "source-only" in gap and "not evidence of safety" in gap for gap in published["gaps"])
    assert published["terminal_status"] == "COMPLETED_WITH_GAPS"
    folder = unit.job.attempt_root / "out"
    index = json.loads(next(folder.rglob("graph-exports.json")).read_bytes())
    assert [item["scope_id"] for item in index["fallback_scopes"]] == [fallback["scope_id"]]
    assert json.loads(next(folder.rglob("summary.json")).read_bytes())["source_fallbacks"] == [fallback]
    # The id comes from the files and the image alone, so a resumed attempt names the same scope.
    first_pass = [item for item in output["databases"] if item["scope"]["mode"] == "manual"]
    again = mod._replay_fallback(unit, mod._settings(unit), first_pass)[0]
    assert again.scope_id == fallback["scope_id"]


def test_files_that_no_step_could_extract_are_a_counted_gap(tmp_path: Path, monkeypatch) -> None:
    with _safety(monkeypatch) as stopped:
        unit, _plan, databases = _review(tmp_path, monkeypatch, paths=("Built/A.cs", "Built/B.cs"),
                                         replays={"built": 2}, source_code=2)
        _output, published = _execute_publish(unit)

    assert stopped == [] and [mode for mode, _paths in databases] == ["manual", "none"]
    assert published["terminal_status"] == "COMPLETED_WITH_GAPS"
    assert any("2 C# file(s)" in gap and "not assessed" in gap and "failed" in gap for gap in published["gaps"])


def test_no_source_only_runtime_is_a_counted_gap(tmp_path: Path, monkeypatch) -> None:
    with _safety(monkeypatch) as stopped:
        unit, _plan, databases = _review(tmp_path, monkeypatch, replays={"built": 2}, runtime={"unavailable": "no image"})
        output, published = _execute_publish(unit)

    assert stopped == [] and len(databases) == 1 and "source_fallbacks" not in output
    assert any("1 C# file(s)" in gap and "not assessed" in gap and "no image" in gap for gap in published["gaps"])


def test_only_files_without_a_finished_database_are_extracted_again(tmp_path: Path, monkeypatch) -> None:
    unit, _plan, databases = _review(
        tmp_path, monkeypatch, paths=("Bad/A.cs", "Good/B.cs", "Loose/C.cs"),
        receipts=(("bad", "Bad"), ("good", "Good")), replays={"bad": 2, "good": 0})
    output, _published = _execute_publish(unit)

    assert sorted(databases[:-1]) == [("manual", ["Bad/A.cs"]), ("manual", ["Good/B.cs"]), ("none", ["Loose/C.cs"])]
    assert databases[-1] == ("none", ["Bad/A.cs"])
    done = [item["path"] for database in output["databases"] if database["terminal_status"] == "SUCCEEDED"
            for item in database["scope"]["files"]]
    assert sorted(done) == ["Bad/A.cs", "Good/B.cs", "Loose/C.cs"]

    # Two built scopes may hold the same file; the one that finished keeps it.
    shared = [{**item, "terminal_status": "FAILED", "replay_failure": "build replay timed out"}
              if item["scope"]["files"][0]["path"] == "Bad/A.cs" and item["scope"]["mode"] == "manual" else item
              for item in output["databases"]]
    assert mod._replay_fallback(unit, mod._settings(unit), shared)[0] is None


def test_a_resumed_attempt_reuses_the_fallback_and_drops_it_once_the_build_replays(
        tmp_path: Path, monkeypatch) -> None:
    replays = {"built": 2}
    unit, _plan, databases = _review(tmp_path, monkeypatch, replays=replays)
    # Checkpoints are used only when the releases of everything behind them are known.
    unit.job.review_policy = ReviewPolicy(releases=ComponentReleases({name: "fixture" for name in (
        "platform", "build_toolchain", "codeql", "codeql_runner", "extractor_csharp", "target_documents")}))
    first, _published = _execute_publish(unit)
    again, _published = _execute_publish(unit)
    [fallback] = first["source_fallbacks"]
    assert again["source_fallbacks"] == [fallback]
    assert [mode for mode, _paths in databases] == ["manual", "none", "manual"]
    [stored] = [path for path in (unit.job.run_root / "jobs").rglob("codeql_database/database")]

    replays["built"] = 0
    last, _published = _execute_publish(unit)
    assert "source_fallbacks" not in last and not stored.exists()
    assert [(item["scope"]["mode"], item["terminal_status"]) for item in last["databases"]] == [("manual", "SUCCEEDED")]


def test_without_the_fallback_setting_a_failed_replay_still_stops_the_review(tmp_path: Path, monkeypatch) -> None:
    with _safety(monkeypatch) as stopped, pytest.raises(safety.ReviewStopped):
        unit, _plan, databases = _review(tmp_path, monkeypatch, replays={"built": 2}, fallback=False)
        _execute_publish(unit)
    assert "codeql.database" in stopped and [mode for mode, _paths in databases] == ["manual"]


def test_a_database_that_leaves_a_later_steps_entry_stops_the_review_even_source_only(
        tmp_path: Path, monkeypatch) -> None:
    with _safety(monkeypatch) as stopped, pytest.raises(safety.ReviewStopped):
        monkeypatch.setattr(mod, "_later_step_entries", lambda _root: ["queries"])
        _queries(tmp_path, monkeypatch, "linux", {})
    assert stopped == ["codeql.database"]


def _over_limit(root: Path) -> None:
    """Results over the configured count, so accepting them needs the accepted target catalog."""
    location = {"physicalLocation": {"artifactLocation": {"uri": "Other/Tool.cs"}, "region": {"startLine": 1}}}
    result = {"ruleId": "cs/x", "message": {"text": "x"}, "locations": [location]}
    atomic_json(root / "sarif/results.sarif", {"version": "2.1.0", "runs": [
        {"tool": {"driver": {"name": "CodeQL", "rules": [{"id": "cs/x"}]}}, "results": [result, result]}]})


def _link(path: Path) -> None:
    held = path.with_name(f"{path.name}-held")
    if path.exists():
        path.rename(held)
    path.symlink_to(held)


def _raises(error: Exception):
    def fail(*_a, **_k):
        raise error
    return fail


CHANGED = mod.FrameworkIntegrityError("CodeQL accepted target snapshot changed")
# Each fault as (what the container leaves instead of good results, what else goes wrong, exit code).
QUERY_FAULTS = {
    "target_snapshot_changed": (_over_limit, ("_accepted_sources", _raises(CHANGED)), 0),
    "target_catalog_unreadable": (_over_limit, ("_accepted_sources", _raises(json.JSONDecodeError("x", "", 0))), 0),
    "results_changed_while_reduced": (_over_limit, ("reduce_sarif", _raises(ValueError("changed"))), 0),
    "unknown_error": (lambda _root: None, ("load_sarif", _raises(ValueError("new"))), 0),
    "unreadable_results": (lambda _root: None, ("load_sarif", _raises(OSError("io"))), 0),
    "linked_results": (lambda root: _link(root / "sarif/results.sarif"), None, 0),
    "linked_results_folder": (lambda root: _link(root / "sarif"), None, 0),
    "linked_selection_record": (lambda root: _link(root / "sarif" / query_policy.SELECTION_NAME), None, 0),
    "linked_unfinished_record": (lambda root: _link(root / "sarif" / query_runner.UNFINISHED_NAME), None, 0),
    "linked_results_of_a_failed_set": (lambda root: _link(root / "sarif/results.sarif"), None, 2),
    "missing_results": (lambda root: (root / "sarif/results.sarif").unlink(), None, 0),
}


def _query_result(tmp_path: Path, monkeypatch, change, patch, code=0):
    good = _write_results

    def write(root: Path) -> None:
        good(root)
        change(root)

    unit, _scope, database, profiles = _queries(tmp_path, monkeypatch, "linux", {"default": 0})
    monkeypatch.setitem(globals(), "_write_results", write)
    settings = replace(mod._settings(unit), result_limit=1)
    monkeypatch.setattr(mod, "_settings", lambda _unit: settings)
    if patch is not None:
        monkeypatch.setattr(mod, *patch)
    if code:
        execute = mod.CodeQLExecutor.func.execute
        monkeypatch.setattr(CodeQLExecutor, "execute", lambda *a, **k: replace(execute(*a, **k), exit_code=code))
    return mod._query_one(unit, database, profiles["default"])


@pytest.mark.parametrize("fault", QUERY_FAULTS)
def test_a_custody_fault_in_source_only_query_results_stops_the_review(tmp_path: Path, monkeypatch, fault) -> None:
    with _safety(monkeypatch) as stopped, pytest.raises(safety.ReviewStopped):
        _query_result(tmp_path, monkeypatch, *QUERY_FAULTS[fault])
    assert stopped == ["codeql.query"]


@pytest.mark.parametrize("fault", QUERY_FAULTS)
def test_a_custody_fault_in_source_only_query_results_is_no_gap_without_safety(
        tmp_path: Path, monkeypatch, fault) -> None:
    with pytest.raises((OSError, ValueError)):
        _query_result(tmp_path, monkeypatch, *QUERY_FAULTS[fault])


MALFORMED = {
    "not_json": b"{", "not_text": b"\xff\xfe", "no_object": b"[]", "wrong_version": b'{"version": "1", "runs": []}',
    "invalid_run": b'{"version": "2.1.0", "runs": [{"results": 5}]}',
    "nested_too_deeply": b"[" * 200_000,
}


@pytest.mark.parametrize("content", MALFORMED)
def test_malformed_source_only_query_results_are_a_named_gap(tmp_path: Path, monkeypatch, content) -> None:
    with _safety(monkeypatch) as stopped:
        result = _query_result(tmp_path, monkeypatch,
                               lambda root: (root / "sarif/results.sarif").write_bytes(MALFORMED[content]), None)
    assert stopped == [] and result["terminal_status"] == "FAILED"
    assert any("1 C# file(s) were not assessed for that query set" in gap for gap in result["gaps"])


def _linked_archive(database: Path) -> None:
    _link(database / "src.zip")


def _folder_archive(database: Path) -> None:
    (database / "src.zip").unlink()
    (database / "src.zip").mkdir()


@pytest.mark.parametrize("mode", ["none", "manual"])
@pytest.mark.parametrize("replace_output", [_linked_archive, _folder_archive, _link], ids=["archive", "folder", "database"])
def test_a_replaced_csharp_database_stops_the_review(tmp_path: Path, monkeypatch, mode, replace_output) -> None:
    """Read on, it would look like a database that captured nothing, which is only a gap or a fallback."""
    archive = archive_workspace

    def write(root: Path) -> None:
        archive(root)
        replace_output(root / "database")

    monkeypatch.setitem(globals(), "archive_workspace", write)
    with _safety(monkeypatch) as stopped, pytest.raises(safety.ReviewStopped):
        unit, _plan, databases = _review(tmp_path, monkeypatch, replays={"built": 0},
                                         receipts=(("built", "Built"),) if mode == "manual" else ())
        _execute_publish(unit)
    assert "codeql.database" in stopped and [item for item, _paths in databases] == [mode]


def test_a_failed_csharp_database_that_leaves_a_later_steps_entry_stops_the_review(tmp_path: Path, monkeypatch) -> None:
    with _safety(monkeypatch) as stopped, pytest.raises(safety.ReviewStopped):
        unit, _plan, databases = _review(tmp_path, monkeypatch, replays={"built": 2})
        monkeypatch.setattr(mod, "_later_step_entries", lambda _root: ["queries"])
        _execute_publish(unit)
    assert "codeql.database" in stopped and [mode for mode, _paths in databases] == ["manual"]


def test_only_a_named_replay_failure_starts_the_fallback(tmp_path: Path, monkeypatch) -> None:
    unit, plan, databases = _review(tmp_path, monkeypatch, replays={"built": 2})
    [built] = plan.scopes
    scope, record, gaps = mod._replay_fallback(
        unit, mod._settings(unit), [{"scope": asdict(built), "terminal_status": "FAILED"}])
    assert (scope, record, databases) == (None, None, [])
    assert gaps == ["csharp: 1 C# file(s) were not assessed by CodeQL; their build replay did not end in a way "
                    "that allows source-only extraction"]


def test_a_changed_frozen_configuration_is_no_missing_source_only_runtime(tmp_path: Path, monkeypatch) -> None:
    unit, _plan = _fixture(tmp_path, paths=("Loose/Tool.cs",))
    monkeypatch.setattr(unit.job, "resolved_config_sha256", "c" * 64, raising=False)
    monkeypatch.setattr(mod, "configuration_snapshot", _raises(ValueError("resolved configuration changed")))
    with pytest.raises(ValueError, match="resolved configuration changed"):
        mod._csharp_source_runtime(unit, SETTINGS, [{"path": "a.cs"}])


def _bad_export(change):
    """An export that passes its manifest's hashes unless ``change`` says otherwise."""
    def write(root: Path) -> None:
        body = b"{}"
        (root / "q.json").parent.mkdir(parents=True, exist_ok=True)
        (root / "q.json").write_bytes(body)
        row = {"query_id": "q", "path": "q.json", "bytes": len(body), "sha256": hashlib.sha256(body).hexdigest()}
        atomic_json(root / mod.EXPORT_MANIFEST_NAME, {
            "schema": mod.EXPORT_MANIFEST_SCHEMA, "export_schema": EXPORT_SCHEMA, "exports": [row]})
        change(root)
    return write


def _linked_file(root: Path) -> None:
    held = (root / "q.json").rename(root.with_name("held"))
    (root / "q.json").symlink_to(held)


# Each fault with the error it must stop on.
EXPORT_FAULTS = {
    "hash_differs": (lambda root: (root / "q.json").write_bytes(b"[]"), "hash differs from its manifest"),
    "linked_file": (_linked_file, "file is invalid"),
    "unlisted_file": (lambda root: (root / "more.json").write_bytes(b"{}"), "unlisted or missing files"),
    "missing_manifest": (lambda root: (root / mod.EXPORT_MANIFEST_NAME).unlink(), "manifest is missing"),
    "linked_folder": (_link, None),
}
MALFORMED_EXPORTS = {
    "breaks_contract": lambda _root: None,
    "manifest_not_json": lambda root: (root / mod.EXPORT_MANIFEST_NAME).write_bytes(b"{"),
}


def _export(tmp_path: Path, monkeypatch, *, change=None, code=0, patch=None):
    class Engine:
        def execute(self, action, _argv, *, scratch_root, database_source=None, failure_is_gap=False):
            if action == "export" and change is not None:
                _bad_export(change)(scratch_root / "exports")
            atomic_json(scratch_root / f"executions/{action}/receipt.json", {**RECEIPT, "action": action})
            return SimpleNamespace(exit_code=-1 if code is None else code, timed_out=code is None, duration_ms=1,
                                   stdout_truncated=False, stderr_truncated=False)

    unit, scope, database, _profiles = _queries(tmp_path, monkeypatch, "linux", {})
    settings = mod._settings(unit)
    settings = replace(settings, export_queries=replace(settings.export_queries, mode="whole_program"))
    monkeypatch.setattr(mod, "_settings", lambda _unit: settings)
    if patch is not None:
        monkeypatch.setattr(mod, *patch)
    return scope, mod._export_one(unit, database, executor_factory=lambda *_a: Engine())


@pytest.mark.parametrize("fault", [*EXPORT_FAULTS, "unknown_error"])
def test_a_custody_fault_in_a_source_only_graph_export_stops_the_review(tmp_path: Path, monkeypatch, fault) -> None:
    change, cause = EXPORT_FAULTS.get(fault, (None, "new"))
    patch = ("load_graph_exports", _raises(ValueError("new"))) if fault == "unknown_error" else None
    with _safety(monkeypatch) as stopped, pytest.raises(safety.ReviewStopped) as stop:
        _export(tmp_path, monkeypatch, change=change, patch=patch)
    assert stopped == ["codeql.export"]
    assert cause is None or cause in str(stop.value.__context__)


@pytest.mark.parametrize("options", [
    {"code": 2}, {"code": None}, *({"change": change} for change in MALFORMED_EXPORTS.values())],
    ids=["failed", "timed_out", *MALFORMED_EXPORTS])
def test_an_ordinary_graph_export_failure_of_source_only_csharp_is_a_named_gap(
        tmp_path: Path, monkeypatch, options) -> None:
    with _safety(monkeypatch) as stopped:
        scope, exported = _export(tmp_path, monkeypatch, **options)

    assert stopped == [] and exported["export_status"] == "FAILED"
    assert any(scope.scope_id in gap and "1 C# file(s) have no CodeQL facts" in gap for gap in exported["gaps"])
