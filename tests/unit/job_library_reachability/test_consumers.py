"""What the gate, the reports, the metrics and the OpenVEX export make of the library rows, and of a run without them."""

from __future__ import annotations

from copy import deepcopy
import json
from pathlib import Path
from typing import Any

import pytest

from appsec_review.config import load_config
from appsec_review.config.operational import operational_changes
from appsec_review.jobs import library_reachability_view as view
from appsec_review.jobs.job_final_report_publication.render import _library_lines
from appsec_review.jobs.job_openvex_export import inputs
from appsec_review.observability.library_reachability import library_reachability_metrics
from appsec_review.orchestration.topology import upstream_closure, wave1_dependencies
from appsec_review.reporting.executive_report import _library_box
from appsec_review.reporting.model import Box, Table
from appsec_review.reporting.telemetry import TelemetryInputs
from appsec_review.reporting.telemetry.overview import overview_sections
from appsec_review.reporting.tokens import BoxKind
from appsec_review.runtime.artifacts import unseal_tree
from appsec_review.runtime.registry import builtin_jobs
from appsec_review.runtime.selection import job_is_enabled
from tests.openvex_input_support import AcceptedInputDisk
from tests.unit.job_openvex_export.test_dependency_publication import ExportUnits, admitted, dependency, produced_reachability
from tests.unit.job_source_only_judgment.support import publish

ROOT = Path(__file__).resolve().parents[3]
JOB = view.LIBRARY_JOB
SWITCHED_ON = {"jobs": {JOB: {"settings": {"enabled": True}}}}


@pytest.fixture(autouse=True)
def _unseal(tmp_path: Path):
    yield
    unseal_tree(tmp_path)


def row(cve: str, status: str, confidence: str = "high", *, binary: str = "game.exe", base: float | None = 9.8) -> dict[str, Any]:
    return {"id": f"{cve}:{binary}", "cve_id": cve, "library": "freetype", "version": "2.4.0", "binary": binary, "status": status,
            "confidence": confidence, "reason": f"why it is {status}",
            "score": {"cvss_base": base, "epss": {"score": 0.25}, "kev": {"listed": cve.endswith("1")}},
            "example_path": {"functions": ["LoadFont", "FT_Open_Face"]}}


ROWS = [row("CVE-2099-0002", "present_reachability_unknown"), row("CVE-2099-0002", "not_present", binary="tool.exe"),
        row("CVE-2099-0001", "reachable_attacker_input"), row("CVE-2099-0003", "reachable_input_unproven", "low"),
        row("CVE-2099-0004", "fixed")]
GAP = {"gap": "no_symbols", "scope": "server.exe", "effect": "its functions aren't known"}


def summary(run_id: str) -> dict[str, Any]:
    metrics: dict[str, Any] = {name: {} for name in ("versions", "linkage", "vulnerable_functions", "binaries", "source", "paths", "confidence")}
    return {"schema": view.SUMMARY_SCHEMA, "run_id": run_id, "status": "completed_with_gaps", "gaps": [GAP], "steps": [],
            "feeds": {"nvd": {"date": "2099-01-01T00:00:00Z"}},
            "metrics": {**metrics, "libraries": {"found": 1}, "cves": {"distinct": 4, "rows": 5},
                        "statuses": {"reachable_attacker_input": 1, "present_reachability_unknown": 1, "fixed": 1}, "answered_share": 0.75}}


def put(run: Path) -> list[dict[str, str]]:
    publish(run, JOB, {"library_reachability_summary/library-reachability.json": summary(run.name),
                       "library_vulnerabilities/vulnerabilities.jsonl": "".join(json.dumps(item) + "\n" for item in ROWS)})
    return view.published_refs(run)


def overview(section: Any) -> list[Box]:
    given = TelemetryInputs(run_id="r", summary={"library_reachability": section}, summary_source="summary.json", summary_sha256=None,
                            events=(), events_sha256=None, torn_tail=False, run_started_at=None, run_ended_at=None,
                            completion_status="UNKNOWN", source_date_epoch=0, jobs=(), named_gaps=())
    return [block for block in overview_sections(given) if isinstance(block, Box) and block.title == view.TITLE]


def test_the_reports_show_the_certified_rows_worst_first(tmp_path: Path) -> None:
    references = put(tmp_path)
    assert len(references) == 2
    document = view.certified(tmp_path, {"bindings": references}, SWITCHED_ON)
    rows = [line.split(" | ") for line in _library_lines(document) if line.startswith("| CVE-")]
    assert [cells[0].removeprefix("| ") for cells in rows] == ["CVE-2099-0001", "CVE-2099-0003", "CVE-2099-0002", "CVE-2099-0004"]
    assert rows[0][4] == "known (KEV)" and rows[2][5] == "game.exe, tool.exe"
    assert any(line.startswith("- gap: ") and "server.exe" in line for line in _library_lines(document))
    box = _library_box(document)
    (table,) = (item for item in box.items if isinstance(item, Table))
    assert box.kind is BoxKind.GAP and [cells[0].text for cells in table.rows][0] == "CVE-2099-0001"


def test_only_bytes_the_gate_certified_are_shown(tmp_path: Path) -> None:
    changed, rows = put(tmp_path)
    for bindings in ([], [changed], [changed, {**rows, "sha256": "0" * 64}]):
        document = view.certified(tmp_path, {"bindings": bindings}, SWITCHED_ON)
        assert document["status"] == "unavailable" and document["rows"] == []
        assert any("no published result" in line for line in _library_lines(document))


def test_a_run_without_the_job_shows_nothing(tmp_path: Path) -> None:
    assert view.published_refs(tmp_path) == []
    for configuration in ({"jobs": {}}, {"jobs": {JOB: {"settings": {"enabled": False}}}}):
        assert view.certified(tmp_path, {"bindings": []}, configuration) is None
    assert _library_lines(None) == []
    assert overview(library_reachability_metrics(tmp_path)) == []


def test_the_metrics_repeat_the_summary_and_never_turn_a_missing_one_into_zero(tmp_path: Path) -> None:
    configuration = tmp_path / "data/configuration/resolved.json"
    configuration.parent.mkdir(parents=True)
    configuration.write_text(json.dumps(SWITCHED_ON))
    missing = library_reachability_metrics(tmp_path)
    assert missing["enabled"] and not missing["available"] and missing["cves"] is None and missing["answered_share"] is None
    assert overview(missing)[0].kind is BoxKind.GAP
    put(tmp_path)
    section = library_reachability_metrics(tmp_path)
    assert section["available"] and section["cves"]["distinct"] == 4 and section["gap_counts"] == {"no_symbols": 1}
    assert len(overview(section)) == 1


@pytest.mark.parametrize("present", [True, False], ids=["with-rows", "without-the-job"])
def test_openvex_says_affected_only_for_a_traced_path(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, present: bool) -> None:
    disk = AcceptedInputDisk(tmp_path, monkeypatch)
    if present:
        disk.authority["bindings"] = sorted([*disk.authority["bindings"], *put(disk.root)], key=lambda item: item["path"])
        disk.publish_gate()
    _, accepted = dependency(disk, document=produced_reachability(disk))
    units = ExportUnits(disk)
    with admitted(disk, accepted):
        companion = units.assemble()["dependencies"]
        units.execute("acceptance.publish_handoff")
    statements = json.loads((disk.root / companion["document"]["path"]).read_bytes())["statements"]
    mine = {item["vulnerability"]["name"]: item["status"] for item in statements if item["vulnerability"]["name"].startswith("CVE-2099")}
    source = json.loads((disk.root / companion["artifact"]["path"]).read_bytes())["source"]
    if not present:
        assert mine == {} and "library_reachability" not in source
        return
    assert source["library_reachability"] == view.published_refs(disk.root)[0]
    # A low-confidence path stays open, and neither "fixed" nor "not present" is ever exported as "not affected".
    assert mine == {"CVE-2099-0001": "affected", "CVE-2099-0002": "under_investigation", "CVE-2099-0003": "under_investigation",
                    "CVE-2099-0004": "under_investigation"}


def test_a_run_frozen_before_the_job_existed_restarts_unchanged() -> None:
    now = json.loads(load_config(ROOT / "appsec-review.toml").resolved_json)
    frozen = deepcopy(now)
    del frozen["jobs"][JOB]
    assert operational_changes(frozen, now) == [] and operational_changes(now, frozen) == []


def test_switched_off_it_is_not_in_the_graph_and_switched_on_it_comes_before_the_review_index() -> None:
    config = load_config(ROOT / "appsec-review.toml")
    assert not job_is_enabled(config, JOB)
    enabled = {name for name in builtin_jobs() if name in config.jobs and job_is_enabled(config, name)}
    without, with_job = wave1_dependencies(enabled), wave1_dependencies(enabled | {JOB})
    assert without is not None and with_job is not None
    assert set(with_job) - set(without) == {JOB} and not any(JOB in parents for parents in without.values())

    def before(graph: Any, name: str) -> set[str]:
        return set(upstream_closure(name, graph, set(graph)))
    for name in without:
        assert before(with_job, name) - {JOB} == before(without, name), "it reorders no other job"
    assert "job_threat_model_generation" in before(with_job, JOB)
    assert all(JOB in before(with_job, name) for name in ("job_review_data_indexing", inputs.GATE_JOB, "job_openvex_export"))
