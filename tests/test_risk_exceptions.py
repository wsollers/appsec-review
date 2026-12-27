"""The private list of accepted risks: its format, what an entry matches, and restarting a run with it."""
from __future__ import annotations

from copy import deepcopy
import json
from pathlib import Path

import pytest

from appsec_review.config import EXCLUSIONS_ENVIRONMENT, load_config
from appsec_review.config.loader import RISK_EXCEPTION_JOBS
from appsec_review.config.operational import MaterialConfigurationChange, operational_changes
from appsec_review.config.risk_exceptions import RiskExceptions, parse_risk_exceptions
from appsec_review.review.lead_families import collect_leads
from appsec_review.review.risk_exceptions import ExceptionPolicy, Fact, build_record, lead_rows, rule_names
from appsec_review.review.scope import accept_manifest
from appsec_review.runtime.resume import job_config_sha256
from appsec_review.storage import file_sha256
from tests.fixtures.inference_review.builder import build_accepted_index_set

ROOT = Path(__file__).resolve().parents[1]
ENTRY = {"id": "EX-1", "product": "example-product", "reason": "Accepted for speed.", "approved_by": "Example Owner",
         "recorded_on": "2026-01-05", "expires_on": "2026-06-30", "rules": ["CHECK_GUARD"], "paths": ["example-*.exe"]}


def entry(**changes) -> dict:
    return {key: value for key, value in {**ENTRY, **changes}.items() if value is not None}


def policy(*entries: dict, as_of: str = "2026-06-30", product: str | None = None) -> ExceptionPolicy:
    return ExceptionPolicy(parse_risk_exceptions({"entries": list(entries)}, product=product), as_of, "test")


def fact(rule: str = "CHECK_GUARD", *names: str, scanner: str = "tool-blint", cwe: str = "CWE-693") -> Fact:
    return Fact(((scanner, rule_names(scanner, rule)),), frozenset({cwe}), tuple((name,) for name in names))


# --------------------------------------------------------------------------------------------- the list

@pytest.mark.parametrize("changes, message", [
    ({"expires_on": None}, "missing: expires_on"),
    ({"expires_on": "2026-02-30"}, "not a calendar date"),
    ({"expires_on": "2025-12-31"}, "before recorded_on"),
    ({"approved_by": " "}, "approved_by"),
    ({"until": "2026-06-30"}, "unknown keys: until"),
    ({"rules": None, "paths": None}, "far too much"),
    ({"rules": None, "paths": ["**/*.*"]}, "far too much"),
    ({"rules": None, "paths": None, "cwes": ["CWE-693"]}, "far too much"),
    ({"rules": None, "paths": None, "scanners": ["tool-blint"]}, "far too much"),
    ({"paths": ["!example.exe"]}, "paths"),
    ({"cwes": ["693"]}, "CWE"),
    ({"fingerprints": ["abc"]}, "fingerprint"),
])
def test_an_incomplete_unknown_or_match_everything_entry_is_refused(changes, message) -> None:
    with pytest.raises(ValueError, match=message):
        parse_risk_exceptions({"entries": [entry(**changes)]})


def test_the_list_refuses_repeated_ids_and_unknown_keys_and_reads_back_what_it_wrote() -> None:
    with pytest.raises(ValueError, match="repeats an entry id"):
        parse_risk_exceptions({"entries": [entry(), entry(paths=["other.exe"])]})
    with pytest.raises(ValueError, match="unknown keys"):
        parse_risk_exceptions({"entries": [entry()], "enabled": True})
    parsed = parse_risk_exceptions({"entries": [entry(reference="RISK-12")], "evaluation_date": "2026-02-01"},
                                   product="example-product")
    assert RiskExceptions.from_view(json.loads(json.dumps(parsed.view()))) == parsed


# ---------------------------------------------------------------------------------------- what it matches

def test_only_the_listed_rule_and_files_are_hidden() -> None:
    listed = policy(entry())
    assert listed.decide(fact("CHECK_GUARD", "data/build/bin/example-main.exe")).hidden
    assert not listed.decide(fact("CHECK_GUARD", "data/build/bin/other.exe")).hidden
    assert not listed.decide(fact("CHECK_OTHER", "data/build/bin/example-main.exe")).hidden
    # One result about a listed and an unlisted file is not covered, nor is one whose file is unknown.
    assert not listed.decide(fact("CHECK_GUARD", "example-main.exe", "other.exe")).hidden
    assert not listed.decide(fact("CHECK_GUARD")).hidden
    # A finding that a second, unlisted check also reported is not covered.
    both = Fact((*fact().origins, *fact("CHECK_OTHER").origins), frozenset(), (("example-main.exe",),))
    assert not listed.decide(both).hidden


def test_an_entry_hides_through_its_last_day_and_then_marks_the_finding() -> None:
    subject = fact("CHECK_GUARD", "example-main.exe")
    assert policy(entry(), as_of="2026-06-30").decide(subject).hidden
    returned = policy(entry(), as_of="2026-07-01").decide(subject)
    assert not returned.hidden and returned.expired.id == "EX-1"
    renewed = policy(entry(), entry(id="EX-2", recorded_on="2026-07-01", expires_on="2026-12-31"), as_of="2026-07-01")
    assert [item.id for item in renewed.decide(subject).active] == ["EX-2"]


def test_an_entry_for_another_product_hides_nothing() -> None:
    subject = fact("CHECK_GUARD", "example-main.exe")
    assert policy(entry(), product="example-product").decide(subject).hidden
    assert not policy(entry(), product="second-product").decide(subject).hidden


def test_hidden_scanner_results_leave_the_review_but_stay_on_record(tmp_path) -> None:
    fixture = build_accepted_index_set(tmp_path)
    pointer = json.loads((fixture.run_root / "data/indices/accepted.json").read_text(encoding="utf-8"))
    path = fixture.run_root / pointer["manifest_path"]
    scope = accept_manifest(fixture.run_root, manifest_path=path, manifest_sha256=file_sha256(path))
    listed = policy(entry(rules=["c.system"], paths=["native/src/io.c"]),
                    entry(id="EX-2", rules=["py.sqli"], paths=["native/**"]))
    before = collect_leads(scope)
    after = collect_leads(scope, exceptions=listed)

    gone = {lead.observation_id for lead in before.leads} - {lead.observation_id for lead in after.leads}
    [excluded] = [item for item in after.excluded if item.reason == "accepted_risk"]
    assert gone == {excluded.lead.observation_id} and excluded.lead.rule_id == "c.system"
    # The rule of EX-2 fired outside the listed path: it is still reviewed, and the entry reads as unused.
    assert "py.sqli" in {lead.rule_id for lead in after.leads}
    record = build_record("run", listed, leads=lead_rows(scope, after.excluded, listed))
    assert [(item["id"], item["unused"], len(item["matched"]["leads"])) for item in record["entries"]] \
        == [("EX-1", False, 1), ("EX-2", True, 0)]


# ---------------------------------------------------------------------------------------- the configuration

def _toml(path: Path, **changes) -> Path:
    rows = "\n".join(f"{key} = {json.dumps(value)}" for key, value in entry(**changes).items())
    path.write_text(f"[[risk_exceptions.entries]]\n{rows}\n", encoding="utf-8")
    return path


def test_a_run_frozen_without_the_list_accepts_it_and_only_the_consumers_change(tmp_path, monkeypatch) -> None:
    monkeypatch.delenv(EXCLUSIONS_ENVIRONMENT, raising=False)
    frozen = load_config(ROOT / "appsec-review.toml")
    configs = [load_config(ROOT / "appsec-review.toml", exclusions=_toml(tmp_path / f"{number}.toml", **changes))
               for number, changes in enumerate(({}, {"expires_on": "2026-12-31"}))]
    documents = [json.loads(config.resolved_json) for config in (frozen, *configs)]
    assert "risk_exceptions" not in documents[0]

    # Adding, changing and removing the list are each admitted, and recorded as a change of coverage.
    for before, after in ((0, 1), (1, 2), (1, 0)):
        changes = operational_changes(documents[before], documents[after])
        assert [change["category"] for change in changes if change["path"] == ["risk_exceptions"]] == ["coverage"]
    broken = deepcopy(documents[1])
    broken["risk_exceptions"]["entries"][0].pop("expires_on")
    with pytest.raises(MaterialConfigurationChange, match="expires_on"):
        operational_changes(documents[0], broken)

    changed = {job_id for job_id in frozen.jobs
               if job_config_sha256(frozen, job_id) != job_config_sha256(configs[0], job_id)}
    assert changed == set(RISK_EXCEPTION_JOBS)


def test_the_repository_configuration_may_not_hold_the_list(tmp_path) -> None:
    path = tmp_path / "appsec-review.toml"
    path.write_text((ROOT / "appsec-review.toml").read_text(encoding="utf-8")
                    + _toml(tmp_path / "list.toml").read_text(encoding="utf-8"), encoding="utf-8")
    with pytest.raises(ValueError, match="local exclusions file"):
        load_config(path)
