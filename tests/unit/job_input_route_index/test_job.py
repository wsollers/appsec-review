"""``job_input_route_index`` in a run: from the stores that belong to the run to one index for each."""
from __future__ import annotations

from copy import deepcopy
import json
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace

import pytest

from appsec_review.config import load_config
from appsec_review.config.operational import operational_changes
from appsec_review.jobs.job_input_route_index import build, build_job, job as module
from appsec_review.machine_faults import MachineFault
from appsec_review.reachability.input_routes import Routes
from appsec_review.runtime.artifacts import iter_instance_gaps, unseal_tree
from appsec_review.storage import file_sha256
from tests.unit.job_program_reachability.support import CLIENT, FINGERPRINT, ROOT, SERVER, Run

JOB = module.JOB_ID


@pytest.fixture(autouse=True)
def _unseal(tmp_path: Path):
    yield
    unseal_tree(tmp_path)


def index(run: Run) -> tuple[dict, str, list[str]]:
    outcome = run.runner.run(build_job(), run_id=run.run_id, target_root=run.source, source_fingerprint=FINGERPRINT)
    current = run.root / "jobs" / JOB / "default/current"
    summary = json.loads((current / "out/input_route_summary" / module.SUMMARY_FILENAME).read_text())
    return summary, outcome["status"]["terminal_status"], [str(gap) for gap in iter_instance_gaps(current)]


def failing(monkeypatch, code: int, message: str) -> None:
    def run(_command, **_options):
        return subprocess.CompletedProcess([], code, "", message)
    monkeypatch.setattr(module, "subprocess", type("Calls", (), {"run": staticmethod(run), "TimeoutExpired": subprocess.TimeoutExpired}))


def test_a_store_gets_an_index_that_leads_back_to_it(tmp_path, monkeypatch):
    run = Run(tmp_path, monkeypatch)
    run.go()
    summary, status, gaps = index(run)
    assert [(row["scope_id"], row["database_identity"], row["entries_by_arrival"]["read"]) for row in summary["builds"]] == [("server", SERVER, 1)]
    for row in summary["builds"]:
        path = run.root / "jobs" / JOB / "default/current/out/input_route_indexes" / row["index"]["file"]
        assert file_sha256(path) == row["index"]["sha256"]
        store = run.root / row["store"]["path"]
        assert file_sha256(store) == row["store"]["sha256"]
        with Routes(path, store) as routes:
            (entry,) = routes.entries()
            assert (entry.source, entry.path, entry.line) == ("network", "src/main.cpp", 2)
            (parse,) = routes.named("parse")
            assert [step.name for step in next(routes.routes(parse)).steps] == ["main", "parse"]
    # What the stores say is missing about them is said here too.
    assert status == ("COMPLETED_WITH_GAPS" if gaps else "SUCCEEDED") and summary["gaps"] == []
    assert not [path for path in (run.root / "jobs" / JOB).rglob("work") if path.is_dir()]


def test_each_store_gets_an_index_of_its_own(tmp_path, monkeypatch):
    run = Run(tmp_path, monkeypatch, databases={"server": SERVER, "client": CLIENT})
    run.go()

    def here(command, **_options):      # starting Python for each store takes seconds, and the test before this one does it
        request = Path(command[-1])
        request.with_name("result.json").write_text(json.dumps(build.build(json.loads(request.read_text()))))
        return subprocess.CompletedProcess([], 0, "", "")
    monkeypatch.setattr(module, "subprocess", type("Calls", (), {"run": staticmethod(here), "TimeoutExpired": subprocess.TimeoutExpired}))
    summary, _status, _gaps = index(run)
    assert [(row["scope_id"], row["database_identity"]) for row in summary["builds"]] == [("client", CLIENT), ("server", SERVER)]
    assert len({row["index"]["file"] for row in summary["builds"]}) == len({row["store"]["path"] for row in summary["builds"]}) == 2


def test_a_store_that_no_index_can_be_made_of_is_a_named_gap(tmp_path, monkeypatch):
    run = Run(tmp_path, monkeypatch)
    run.go()
    failing(monkeypatch, 1, "error: it needed more than the 4096 MB of build_memory_mb\n")
    summary, status, gaps = index(run)
    assert (summary["builds"], status) == ([], "COMPLETED_WITH_GAPS")
    assert "no index for the build server of server: error: it needed more than" in summary["gaps"][0]
    assert any("no index for the build server" in gap for gap in gaps)


@pytest.mark.parametrize("error, reraised", [
    (TimeoutError("input_route_index.build admission timed out waiting for aggregate capacity"), False),
    (PermissionError(13, "Permission denied"), False), (OSError(28, "No space left on device"), True)], ids=["room", "file", "disk"])
def test_a_store_that_gets_no_room_is_a_named_gap_and_the_next_one_is_made(tmp_path, monkeypatch, error, reraised):
    run = Run(tmp_path, monkeypatch, databases={"server": SERVER, "client": CLIENT})
    run.go()
    real = module.ResourceAdmission.reserve

    def reserve(self, *arguments, **options):
        if options["scope_id"] == "client":
            raise error
        return real(self, *arguments, **options)
    monkeypatch.setattr(module.ResourceAdmission, "reserve", reserve)
    if reraised:
        with pytest.raises(Exception, match="No space left"):
            index(run)
        return
    summary, status, _gaps = index(run)
    assert ([row["scope_id"] for row in summary["builds"]], status) == (["server"], "COMPLETED_WITH_GAPS")
    assert "no index for the build client of client" in summary["gaps"][0] and str(error) in summary["gaps"][0]


def test_a_database_without_a_store_is_a_named_gap(tmp_path, monkeypatch):
    summary, status, _gaps = index(Run(tmp_path, monkeypatch))
    assert (summary["builds"], status) == ([], "COMPLETED_WITH_GAPS") and summary["gaps"]


def test_a_run_without_cpp_has_nothing_to_index(tmp_path, monkeypatch):
    summary, status, gaps = index(Run(tmp_path, monkeypatch, databases={}))
    assert (summary["builds"], summary["gaps"], status, gaps) == ([], [], "NOT_APPLICABLE", [])


def test_a_fault_of_the_machine_is_not_taken_for_a_fault_of_the_store(tmp_path, monkeypatch):
    failing(monkeypatch, module.FAULT, "error: No space left on device")
    config = load_config(ROOT / "appsec-review.toml")
    job = SimpleNamespace(metadata_root=tmp_path, review_policy=config.review_policy, run_root=tmp_path,
                          events=SimpleNamespace(write=lambda *_args, **_values: None))
    unit = SimpleNamespace(job=job, unit_root=tmp_path / "unit", unit_id=module.INDEX)
    with pytest.raises(MachineFault, match="No space left"):
        module._make(unit, module.validated(_settings()), tmp_path / "store.sqlite", {"build": "server"}, "server")


def _settings():
    return dict(load_config(ROOT / "appsec-review.toml").job(JOB).settings)



@pytest.mark.parametrize("change", [{"enabled": 1}, {"build_memory_mb": 0}, {"build_timeout_seconds": True}, {"more": 1}],
                         ids=lambda change: "-".join(change))
def test_a_wrong_setting_is_refused(change):
    with pytest.raises(ValueError, match=JOB):
        module.validated({**_settings(), **change})


def test_a_run_that_began_without_the_job_continues_and_says_that_it_is_switched_on():
    now = json.loads(load_config(ROOT / "appsec-review.toml").resolved_json)
    frozen = deepcopy(now)
    del frozen["jobs"][JOB]
    assert operational_changes(frozen, now) == [
        {"job_id": JOB, "path": ["settings", "enabled"], "category": "coverage", "before": False, "after": True}]


def test_the_command_of_the_process_reports_what_is_wrong_with_a_store(tmp_path):
    (tmp_path / "bad.sqlite").write_bytes(b"not a store")
    request = tmp_path / "request.json"
    request.write_text(json.dumps({"store": str(tmp_path / "bad.sqlite"), "output": str(tmp_path / "index"), "memory_mb": 1024}))
    done = subprocess.run([sys.executable, "-m", module.build.__name__, str(request)], capture_output=True, text=True, check=False)
    assert done.returncode == 1 and "error:" in done.stderr and "Traceback" not in done.stderr
    assert not (tmp_path / "result.json").exists()
