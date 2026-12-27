"""Accepted risks in the published reports, and the operator's post-filter over a finished run.

The chain is the offline one of tests/test_final_report.py: a scripted review, the gate, then the report.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re

import pytest

from appsec_review.config import EXCLUSIONS_ENVIRONMENT, load_config
import appsec_review.reporting.risk_exceptions_filter as post_filter
from appsec_review.reporting.__main__ import main
from appsec_review.runtime.configuration import persist_configuration_revision
import tests.final_report_support as support
from tests.final_report_support import GATE, REPORT, environment, job_tables, run_review_chain
from tests.fixtures.inference_review.acceptance import JOB, write_config
from tests.test_final_report import _wave3_final_report_runtime_shims  # noqa: F401

DETAILED = "job_detailed_finding_report"
COMMON = {"product": "example-product", "reason": "Accepted for speed.", "approved_by": "Example Owner"}
# The scripted review reports this rule once and turns it into one CWE-89 finding.
ACTIVE = {"id": "EX-1", **COMMON, "recorded_on": "2020-01-01", "expires_on": "2099-12-31",
          "rules": ["py.sqli"], "paths": ["svc/api/handler.py"]}
EXPIRED = {"id": "EX-2", **COMMON, "recorded_on": "2020-01-01", "expires_on": "2020-12-31",
           "cwes": ["CWE-120"], "paths": ["native/src/*.c"]}
UNUSED = {**ACTIVE, "id": "EX-3", "paths": ["svc/api/new.py"]}
AS_OF = "2026-06-01"
TITLE = "sql_injection (CWE-89)"
MARKED = "memory_corruption (CWE-120) [exception EX-2 expired on 2020-12-31]"


def write_list(path: Path, *entries: dict) -> Path:
    tables = ["\n".join(f"{key} = {json.dumps(value)}" for key, value in entry.items()) for entry in entries]
    path.write_text(f'[risk_exceptions]\nevaluation_date = "{AS_OF}"\n'
                    + "".join(f"\n[[risk_exceptions.entries]]\n{table}\n" for table in tables), encoding="utf-8")
    return path


def digests(root: Path) -> dict[str, str]:
    """Every file, link and directory of a tree."""
    found = {}
    for path in sorted(root.rglob("*")):
        name = path.relative_to(root).as_posix()
        found[name] = (os.readlink(path) if path.is_symlink() else "directory" if path.is_dir()
                       else hashlib.sha256(path.read_bytes()).hexdigest())
    return found


def titles(report: dict) -> list[str]:
    return sorted(item["title"] for name in ("findings", "verification_backlog", "withheld") for item in report[name])


def matched(record: dict) -> dict:
    return {entry["id"]: (entry["status"], entry["unused"], entry["matched"]) for entry in record["entries"]}


@pytest.fixture(scope="module")
def reviewed(tmp_path_factory, _wave3_final_report_runtime_shims):  # noqa: F811
    """A run reviewed without a list, post-filtered, and then its report job run again with the list."""
    base = tmp_path_factory.mktemp("risk-exceptions")
    patch = pytest.MonkeyPatch()
    patch.setattr(support, "write_chain_config", lambda directory, runs: write_config(
        directory, runs, extra=job_tables(GATE) + job_tables(REPORT) + job_tables(DETAILED)))
    accepted = post_filter._attempt_configuration
    # The detailed report job needs its container image; its settings are in the run's configuration.
    patch.setattr(post_filter, "_attempt_configuration",
                  lambda root, job_id: accepted(root, REPORT if job_id == DETAILED else job_id))
    try:
        chain = run_review_chain(base / "chain", base / "logs")
        listing = write_list(base / "list.toml", ACTIVE, EXPIRED, UNUSED)
        plain = chain.read(REPORT, "report.assemble", "final-report.json")
        before = digests(chain.run_root)
        command = ["exceptions", "--run", str(chain.run_root), "--exceptions", str(listing), "--as-of", AS_OF, "--out"]
        assert [main([*command, str(base / name)]) for name in ("one", "two")] == [0, 0]
        unchanged = digests(chain.run_root) == before
        with environment({**chain.env, EXCLUSIONS_ENVIRONMENT: str(listing)}):
            # The restart's own admission of the changed configuration.
            persist_configuration_revision(load_config(chain.config), chain.run_root)
            chain.run_report()
        yield chain, base, plain, unchanged
    finally:
        patch.undo()


def test_the_post_filter_is_repeatable_and_leaves_the_run_unchanged(reviewed) -> None:
    _, base, _, unchanged = reviewed
    assert unchanged
    assert digests(base / "one") == digests(base / "two")


def test_the_post_filter_gives_the_same_reports_as_the_report_job(reviewed) -> None:
    chain, base, _, _ = reviewed
    for unit, names in (("report.assemble", ("final-report.json", "findings.sarif")),
                        ("report.render", ("final-report.md", "final-report.html", "critical-sast-tracker.html"))):
        for name in names:
            # A tracker cites the report document it was drawn beside, which differs between the attempts.
            job, filtered = (re.sub(rf"<li><code>jobs/{REPORT}/[^<]*</code><br><code>[^<]*</code></li>\s*", "",
                                    path.read_text(encoding="utf-8"))
                             for path in (chain.unit_file(REPORT, unit, name), base / "one" / name))
            assert filtered == job, name
    job, filtered = (json.loads((path / "risk-exceptions.json").read_text(encoding="utf-8")) for path in (
        chain.unit_file(REPORT, "report.assemble", "final-report.json").parent, base / "one"))
    # This review ran without the list, so only the post-filter can say which scanner results it covers.
    assert [item["matched"]["findings"] for item in job["entries"]] \
        == [item["matched"]["findings"] for item in filtered["entries"]]
    assert job["summary"]["hidden_total"] == filtered["summary"]["hidden_total"] == 1


def test_a_covered_finding_is_recorded_and_absent_from_every_report(reviewed) -> None:
    _, base, plain, _ = reviewed
    report = json.loads((base / "one" / "final-report.json").read_text(encoding="utf-8"))
    record = json.loads((base / "one" / "risk-exceptions.json").read_text(encoding="utf-8"))
    assert set(titles(plain)) - set(titles(report)) == {TITLE, "memory_corruption (CWE-120)"}
    assert set(titles(report)) - set(titles(plain)) == {MARKED}

    [finding] = record["entries"][0]["matched"]["findings"]
    assert finding["title"] == TITLE and record["entries"][0]["expires_on"] == "2099-12-31"
    assert [(item["id"], item["status"], item["unused"]) for item in record["entries"]] \
        == [("EX-1", "active", False), ("EX-2", "expired", False), ("EX-3", "active", True)]
    for path in sorted((base / "one").rglob("*")):
        if path.is_file() and not path.name.startswith("risk-exceptions."):
            text = path.read_text(encoding="utf-8")
            assert finding["finding_package_id"] not in text and finding["claim_id"] not in text, path.name
    [line] = [item["statement"] for item in report["limitations"] if item["limitation_id"] == "risk_exceptions_active"]
    assert line == "1 finding is covered by 1 active exception and not listed here; see risk-exceptions.json."
    markdown = (base / "one" / "final-report.md").read_text(encoding="utf-8")
    assert line in markdown and MARKED in markdown.replace("\\", "")


def test_the_post_filter_refuses_the_run_directory_a_used_directory_and_a_bad_date(reviewed, tmp_path, capsys) -> None:
    chain, base, _, _ = reviewed
    command = ["exceptions", "--run", str(chain.run_root), "--exceptions", str(base / "list.toml")]
    assert main([*command, "--as-of", AS_OF, "--out", str(chain.run_root / "filtered")]) == 2
    assert main([*command, "--as-of", AS_OF, "--out", str(base / "one")]) == 2
    assert main([*command, "--as-of", "soon", "--out", str(tmp_path / "new")]) == 2
    assert not (tmp_path / "new").exists() and not (chain.run_root / "filtered").exists()
    assert capsys.readouterr().err.count("error: ") == 3


def test_a_review_with_the_list_spends_no_model_turn_on_a_covered_result(tmp_path) -> None:
    listing = write_list(tmp_path / "list.toml", ACTIVE, EXPIRED)
    with environment({EXCLUSIONS_ENVIRONMENT: str(listing)}):
        chain = run_review_chain(tmp_path / "chain", tmp_path / "logs")
        report = chain.read(REPORT, "report.assemble", "final-report.json")
        record = json.loads(chain.unit_file(REPORT, "report.assemble", "risk-exceptions.json").read_text("utf-8"))
        [lead] = record["entries"][0]["matched"]["leads"]
        assert lead["rule_id"] == "py.sqli" and record["entries"][0]["matched"]["findings"] == []
        assert TITLE not in titles(report) and MARKED in titles(report)
        requests = [path.read_text(encoding="utf-8") for path in (tmp_path / "logs" / "captures").rglob("*")
                    if path.is_file()]
        assert requests and not any('"py.sqli"' in text and "lead_menu" in text for text in requests)
        # The post-filter reads that run to the same result as its own report job.
        out = tmp_path / "out"
        assert main(["exceptions", "--run", str(chain.run_root), "--exceptions", str(listing), "--as-of", AS_OF,
                     "--out", str(out)]) == 0
        assert (out / "final-report.json").read_bytes() \
            == chain.unit_file(REPORT, "report.assemble", "final-report.json").read_bytes()
        assert matched(json.loads((out / "risk-exceptions.json").read_text(encoding="utf-8"))) == matched(record)

        # Withdrawing the entry cannot show what was never reviewed, so the filtered report says so.
        assert main(["exceptions", "--run", str(chain.run_root), "--exceptions",
                     str(write_list(tmp_path / "shorter.toml", EXPIRED)), "--as-of", AS_OF,
                     "--out", str(tmp_path / "shorter")]) == 0
        shorter = json.loads((tmp_path / "shorter" / "final-report.json").read_text(encoding="utf-8"))
        assert "risk_exceptions_not_reviewed" in {item["limitation_id"] for item in shorter["limitations"]}
