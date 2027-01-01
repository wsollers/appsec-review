"""An archived run has only its reports and job records left; no command may read that as "nothing found"."""

from __future__ import annotations

import importlib
import importlib.util
from pathlib import Path
import sys

import pytest

from appsec_review.owasp_workbench.indexes import WorkbenchIndex

ROOT = Path(__file__).resolve().parents[1]
RUN_ID = "2026-01-02-0001"
HASH = "a" * 40
COMMANDS = {
    "library_reachability.__main__": ["--run RUN --output-dir NEW"],
    "reachability.__main__": ["import --from NEW --run RUN --metadata-root NEW"],
    "reporting.cell_outcomes": ["--run RUN"],
    "reporting.owasp_batches": ["--run RUN"],
    "reporting.smoke_score": ["--run RUN", "--run OTHER --decision-baseline RUN"],
    "reporting.suite.truth_audit": ["--run RUN"],
    "reporting.live_report": ["--run-id ID --runs-root RUNS --export-html -"],
    "reporting.live_issue_trackers": ["--run-id ID --runs-root RUNS"],
    "reporting.__main__": [
        *(f"{command} --run ID --runs-dir RUNS" for command in ("telemetry", "efficacy", "benchmark", "suite")),
        *(f"{command} --run RUN --out NEW" for command in ("render", "findings-summary", "exceptions")),
        "model-comparison --include-live-run RUN --runs-dir RUNS",
    ],
    "observability.operator": ["RUN"],
    "observability.monitor": ["--run-id ID --runs-root RUNS"],
    "observability.quality": [f"--report NEW --cases NEW --implementation-sha {HASH} --output NEW --run RUN"],
    "observability.findings.cli": [
        f"snapshot --run RUN --target-id demo --source-revision {HASH} --history NEW",
        "scorecard --history NEW --target-id demo --run-id ID --run RUN",
        "decision-audit --run RUN --template population",
        "bounded-club --run RUN",
        "independent-club --run RUN",
    ],
    "acceptance.funnel": ["--run RUN"],
    "acceptance.scoring": ["--run RUN"],
    "acceptance.topology": ["score --run RUN"],
    "scripts/archive-run-comparison.py": ["--run-id ID --runs-root RUNS --dest-root NEW"],
    "scripts/compare-view-callers.py": ["--runs-dir RUNS --run-id ID --package NEW --out NEW"],
    "scripts/collect-step-resources.py": ["RUN --label demo --out NEW"],
}


@pytest.fixture
def runs(tmp_path: Path) -> Path:
    for name in (RUN_ID, "2026-01-02-0002"):
        # What stays after archiving, as far as a command may look for it before it reads results.
        (tmp_path / "runs" / name / "jobs/job_inference_security_review").mkdir(parents=True)
        (tmp_path / "runs" / name / "data").mkdir()
        (tmp_path / "runs" / name / "run.json").write_text('{"schema": "appsec-review/run/1"}')
    (tmp_path / "runs" / RUN_ID / "ARCHIVED.json").write_text("{}")
    return tmp_path / "runs"


@pytest.mark.parametrize(("module", "command"), [(module, command) for module, commands in COMMANDS.items()
                                                 for command in commands])
def test_a_command_refuses_an_archived_run(runs: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch,
                                           module: str, command: str) -> None:
    if module.endswith(".py"):
        spec = importlib.util.spec_from_file_location("archived_run_script", ROOT / module)
        assert spec and spec.loader
        program = importlib.util.module_from_spec(spec)
        monkeypatch.setitem(sys.modules, spec.name, program)
        spec.loader.exec_module(program)
    else:
        program = importlib.import_module(f"appsec_review.{module}")
    words = {"RUN": str(runs / RUN_ID), "OTHER": str(runs / "2026-01-02-0002"), "RUNS": str(runs), "ID": RUN_ID,
             "NEW": str(runs.parent / "new")}
    try:
        code = program.main([words.get(word, word) for word in command.split()])
        said = ""
    except SystemExit as error:
        code, said = error.code, str(error.code)
    except FileNotFoundError as error:  # Ends the program with code 1 and this text
        code, said = 1, str(error)
    said += capsys.readouterr().err
    assert code not in (0, None) and f"{RUN_ID} was archived and its data deleted here; restore it first" in said


def test_the_workbench_refuses_an_archived_run(runs: Path) -> None:
    with pytest.raises(FileNotFoundError, match="was archived"):
        WorkbenchIndex(runs, RUN_ID)
