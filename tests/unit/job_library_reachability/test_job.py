"""``job_library_reachability`` in a run: what it publishes when it works, when it is off and when it can't."""

from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timezone
import json
from pathlib import Path
import shutil
import sqlite3
from types import MappingProxyType
from typing import Any

import jsonschema
import pytest

from appsec_review.config import load_config
from appsec_review.jobs import artifacts as A
from appsec_review.jobs.job_library_reachability import build_job, job as module
from appsec_review.runtime import JobRunner
from appsec_review.runtime.artifacts import iter_instance_gaps, resolve_artifact_inputs, unseal_tree
from tests import library_reachability_support as support

ROOT = Path(__file__).resolve().parents[3]
JOB = module.JOB_ID


@pytest.fixture(autouse=True)
def _unseal(tmp_path: Path):
    yield
    unseal_tree(tmp_path)


class Run:
    def __init__(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, **settings: Any) -> None:
        base = load_config(ROOT / "appsec-review.toml")
        mine = base.jobs[JOB]
        self.config = replace(
            base, jobs=MappingProxyType({**base.jobs, JOB: replace(mine, settings=MappingProxyType({**mine.settings, "enabled": True, **settings}))}),
            runtime=replace(base.runtime, runs_dir=tmp_path / "runs", data_dir=tmp_path / "data", metadata_dir=tmp_path / "runs/metadata"))
        self.runner = JobRunner(self.config, oom_guard=False)
        self.run_id, self.root = self.runner.runs.create(datetime(2099, 1, 1, tzinfo=timezone.utc))
        self.pins: list[str] = []
        monkeypatch.setattr(module, "_cache", lambda *_: tmp_path / "cache")
        monkeypatch.setattr(module, "snapshots", lambda _root: support_snapshots(tmp_path / "feeds"))
        monkeypatch.setattr(module, "consume_pin", lambda _root, pin: self.pins.append(pin["feed_id"]))

    def go(self) -> tuple[dict[str, Any], dict[str, Any]]:
        outcome = self.runner.run(build_job(processes=0), run_id=self.run_id)
        (found,) = resolve_artifact_inputs(self.root, A.LIBRARY_REACHABILITY_SUMMARY)
        summary = found.read_json()
        valid(summary, "library-reachability")
        return outcome, summary

    def lines(self, artifact: Any) -> list[dict[str, Any]]:
        (found,) = resolve_artifact_inputs(self.root, artifact)
        return [json.loads(line) for line in found.path.read_text().splitlines()]

    def shard(self) -> tuple[list[dict[str, Any]], list[tuple[str, str]]]:
        (found,) = resolve_artifact_inputs(self.root, A.LIBRARY_REACHABILITY_OBSERVATIONS)
        with sqlite3.connect(f"file:{found.path}?immutable=1", uri=True) as db:
            return [json.loads(row[0]) for row in db.execute("SELECT payload_json FROM entities ORDER BY native_id")], \
                db.execute("SELECT status, gap FROM coverage").fetchall()

    def gaps(self) -> list[str]:
        return [str(gap) for gap in iter_instance_gaps(self.root / "jobs" / JOB / "default" / "current")]


support_snapshots = module.snapshots


def valid(document: Any, name: str) -> None:
    schema = json.loads((ROOT / "docs/schemas/library-reachability" / f"{name}.schema.json").read_text())
    jsonschema.Draft202012Validator(schema).validate(document)


@pytest.mark.skipif(not (shutil.which("gcc") and shutil.which("ar")), reason="needs gcc and ar to build the sample product")
def test_a_run_publishes_rows_paths_and_leads(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    run = Run(tmp_path, monkeypatch, environment=("CR:H",))
    support.write_feeds(tmp_path / "feeds")
    made = support.compile_product(tmp_path / "source", support.workspace_of(run.root))
    support.write_run(run.root, support.SOURCES, made, listed=[path for path in support.SOURCES if path.startswith(("game/", "tools/"))])
    outcome, summary = run.go()

    assert outcome["status"]["terminal_status"] == "COMPLETED_WITH_GAPS"
    assert summary["run_id"] == run.run_id and summary["environment"] == {"CR": "H"}
    assert sorted(run.pins) == sorted(summary["feeds"]), "every feed the result names was recorded for the run"
    rows, traces = run.lines(A.LIBRARY_VULNERABILITIES), run.lines(A.LIBRARY_TRACES)
    for row in rows:
        valid(row, "library-vulnerability")
    for trace in traces:
        valid(trace, "library-trace")
    assert {row["trace_id"] for row in rows if row["trace_id"]} == {trace["trace_id"] for trace in traces}
    assert [step["step"] for step in summary["steps"]] == [
        "inventory", "source_graph", "binary_graphs", "linkage", "harvest", "functions", "call_trees", "score"]

    # A compiled folder that the target copy lacks is one gap of the job, not only a line in the summary.
    assert any("libs" in text for text in run.gaps())
    payloads, coverage = run.shard()
    leads = {item["subject"] + " " + item["rule_id"]: item for item in payloads if item["record_kind"] == "finding"}
    reached = leads["freetype@2.4.0 CVE-2099-0001"]
    assert reached["observation"]["status"] == "reachable_attacker_input" and reached["known_exploited"]
    assert reached["observation"]["matches"][0]["artifact"]["purl"] == "pkg:generic/freetype@2.4.0"
    # Code that this old release doesn't have is written down, but is no lead.
    absent = next(item for item in payloads if item["subject"] == "freetype@2.4.0" and item["rule_id"] == "CVE-2099-0002")
    assert absent["record_kind"] != "finding" and "matches" not in absent["observation"]
    assert [status for status, _detail in coverage] == ["partial"]
    events = [json.loads(line) for path in sorted(run.root.glob(f"jobs/{JOB}/**/events.jsonl")) for line in path.read_text().splitlines()]
    assert {"LIBRARY_STEP_FINISHED", "LIBRARY_REACHABILITY_PUBLISHED"} <= {item.get("event") for item in events}


def test_a_run_without_build_evidence_names_what_is_missing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    run = Run(tmp_path, monkeypatch)
    outcome, summary = run.go()
    assert outcome["status"]["terminal_status"] == summary["status"].upper() == "COMPLETED_WITH_GAPS"
    assert summary["metrics"]["answered_share"] is None, "nothing was answered, which isn't the same as nothing vulnerable"
    assert {"feed_missing", "no_binaries", "no_call_index", "no_function_tags", "no_scanner_results", "no_package_list"} <= {
        gap["gap"] for gap in summary["gaps"]}
    assert run.lines(A.LIBRARY_VULNERABILITIES) == [] and run.gaps()


def test_a_feed_that_fails_its_check_is_not_used(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    run = Run(tmp_path, monkeypatch)
    support.write_feeds(tmp_path / "feeds")

    def refuse(_root: Path, pin: dict[str, Any]) -> None:
        if pin["feed_id"] == "nvd":
            raise ValueError("manifest differs")
    monkeypatch.setattr(module, "consume_pin", refuse)
    _outcome, summary = run.go()
    assert "nvd" not in summary["feeds"] and "osv" in summary["feeds"]
    assert any(gap["gap"] == "feed_not_verified" and gap["scope"] == "nvd" for gap in summary["gaps"])


def test_a_failed_analysis_is_published_as_unknown(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    run = Run(tmp_path, monkeypatch)

    def broken(*_args: Any, **_kwargs: Any) -> None:
        raise RuntimeError("disk full")
    monkeypatch.setattr(module, "run", broken)
    outcome, summary = run.go()
    assert outcome["status"]["terminal_status"] == "COMPLETED_WITH_GAPS"
    assert summary["status"] == "degraded" and summary["metrics"] is None
    assert [gap["gap"] for gap in summary["gaps"]] == ["analysis_failed"]
    payloads, coverage = run.shard()
    assert payloads == [] and coverage[0][0] == "partial"


def test_switched_off_it_reads_nothing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    run = Run(tmp_path, monkeypatch, enabled=False)
    monkeypatch.setattr(module, "read_run", lambda *_: pytest.fail("a disabled job reads no evidence"))
    outcome, summary = run.go()
    assert outcome["status"]["terminal_status"] == "NOT_APPLICABLE" and summary["status"] == "disabled"


@pytest.mark.parametrize("change", [
    {"processes": 0}, {"cache_root": "/var/cache"}, {"releases_root": "../elsewhere"}, {"environment": "CR:H"},
    {"environment": ["CR:X9"]}, {"unknown": 1}], ids=lambda change: next(iter(change)))
def test_wrong_settings_are_refused(change: dict[str, Any]) -> None:
    good = dict(load_config(ROOT / "appsec-review.toml").jobs[JOB].settings)
    module.validated(good)
    with pytest.raises(ValueError, match=JOB if "environment" not in change or change["environment"] == "CR:H" else "CR:X9"):
        module.validated({**good, **change})


def test_only_the_enabled_job_reads_the_declared_input_functions(tmp_path: Path) -> None:
    entries = tmp_path / "local-exclusions.toml"
    entries.write_text('[[declared_entry_points.entries]]\nfunction = "Receiver::HandleMessage"\npath = "src/Receiver.cpp"\n', encoding="utf-8")
    text = (ROOT / "appsec-review.toml").read_text(encoding="utf-8")
    head, tail = text.split("[jobs.job_library_reachability.settings]\nenabled = false\n")
    switched_on = tmp_path / "appsec-review.toml"
    switched_on.write_text(f"{head}[jobs.job_library_reachability.settings]\nenabled = true\n{tail}", encoding="utf-8")

    off = load_config(ROOT / "appsec-review.toml", exclusions=entries).jobs[JOB]
    enabled = load_config(switched_on, exclusions=entries).jobs[JOB]
    assert off.declared_entry_points is None
    assert [item.function for item in enabled.declared_entry_points.entries] == ["Receiver::HandleMessage"]
