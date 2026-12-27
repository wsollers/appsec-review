"""The private suppression list: its format, what it matches, and restarting a run with it."""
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
from appsec_review.review.risk_exceptions import (
    ExceptionPolicy, Fact, build_record, lead_rows, render_record, rule_names,
)
from appsec_review.review.scope import accept_manifest
from appsec_review.runtime.resume import job_config_sha256
from appsec_review.storage import file_sha256
from tests.fixtures.inference_review.builder import build_accepted_index_set
from tests.risk_exceptions_fixture import BINARIES, BUNDLED, publish_binaries

ROOT = Path(__file__).resolve().parents[1]
ENTRY = {"id": "EX-1", "product": "example-product", "reason": "Accepted for speed.", "approved_by": "Example Owner",
         "recorded_on": "2026-01-05", "expires_on": "2026-06-30", "rules": ["CHECK_GUARD"], "paths": ["example-*.exe"]}


def entry(**changes) -> dict:
    return {key: value for key, value in {**ENTRY, **changes}.items() if value is not None}


def policy(*entries: dict, as_of: str = "2026-06-30", product: str | None = None) -> ExceptionPolicy:
    return ExceptionPolicy(parse_risk_exceptions({"entries": list(entries)}, product=product), as_of, "test")


def rules(*names: str) -> ExceptionPolicy:
    return ExceptionPolicy(parse_risk_exceptions({"rules": list(names)}))


def fact(rule: str = "CHECK_GUARD", *names: str, scanner: str = "tool-blint", cwe: str = "CWE-693") -> Fact:
    return Fact(((scanner, rule_names(scanner, rule)),), frozenset({cwe}), tuple((name,) for name in names))


# --------------------------------------------------------------------------------------------- the list

@pytest.mark.parametrize("changes, message", [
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
def test_a_wrong_or_match_everything_entry_is_refused(changes, message) -> None:
    with pytest.raises(ValueError, match=message):
        parse_risk_exceptions({"entries": [entry(**changes)]})


def test_two_plain_lists_need_nothing_else() -> None:
    parsed = parse_risk_exceptions({"rules": ["CHECK_GUARD"], "findings": ["finding-1"]})
    listed = ExceptionPolicy(parsed)
    assert listed.decide(fact("CHECK_GUARD", "any.exe")).hidden and listed.decide(fact("CHECK_GUARD")).hidden
    assert not listed.decide(fact("CHECK_OTHER", "any.exe")).hidden
    assert RiskExceptions.from_view(json.loads(json.dumps(parsed.view()))) == parsed
    # Nothing about dates, people or tickets is asked for, so nothing about them is shown.
    text = render_record(build_record("run", listed, leads=[
        {"observation_id": "one", "scanner": "tool-blint", "rule_id": "CHECK_GUARD", "files": [["any.exe"]],
         "cwes": [], "severity": "high", "message": "", "entry_ids": ["rule CHECK_GUARD"]}]))
    assert "| rule CHECK_GUARD | active | 1 |" in text and "| finding finding-1 | matched nothing | 0 |" in text
    for word in ("None", "expire", "Expire", "Approved", "Reference", "as of", "unknown"):
        assert word not in text
    with pytest.raises(ValueError, match="lists nothing"):
        parse_risk_exceptions({"rules": [], "findings": []})


def test_an_entry_needs_no_metadata_and_without_a_date_never_expires() -> None:
    listed = policy({"rules": ["CHECK_GUARD"], "paths": ["example-*.exe"]}, as_of="2999-01-01")
    [active] = listed.decide(fact("CHECK_GUARD", "example-main.exe")).active
    assert active.id == "entry rules CHECK_GUARD; paths example-*.exe"
    assert active.view() == {"rules": ["CHECK_GUARD"], "paths": ["example-*.exe"]}


def test_the_list_refuses_repeated_ids_and_unknown_keys_and_reads_back_what_it_wrote() -> None:
    with pytest.raises(ValueError, match="repeats an entry: EX-1"):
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
    record = build_record("run", listed, **lead_rows(scope, after, listed))
    assert [(item["id"], item["unused"], len(item["matched"]["leads"])) for item in record["entries"]] \
        == [("EX-1", False, 1), ("EX-2", True, 0)]


# ------------------------------------------------------------- one scanner result, several protections

@pytest.fixture(scope="module")
def binaries(tmp_path_factory):
    return publish_binaries(build_accepted_index_set(tmp_path_factory.mktemp("binaries")))


def _review(binaries, listed: ExceptionPolicy) -> tuple[set[str], dict[str, dict], dict[str, dict]]:
    """The hidden results, their record rows, and the rows of results that stay, by fixture name."""
    scope, ids = binaries
    names = {value: key for key, value in ids.items()}
    collection = collect_leads(scope, exceptions=listed)
    rows = lead_rows(scope, collection, listed)
    hidden = {names[item.lead.observation_id] for item in collection.excluded if item.reason == "accepted_risk"}
    shown = {names[lead.observation_id] for lead in collection.leads if lead.observation_id in names}
    assert not hidden & shown and "elf" in shown
    return (hidden, *({names[row["observation_id"]]: row for row in rows[kind]}
                      for kind in ("leads", "still_reported")))


CFG_RESULTS = {f"pe.guard_cf:{name}" for name in ("cfg", "cfg_nx", "cfg_32", "driver")}


@pytest.mark.parametrize("rule", ["pe.guard_cf", "binary_hardening/control_flow"])
def test_a_control_flow_guard_rule_hides_only_files_that_lack_nothing_else(binaries, rule) -> None:
    hidden, leads, stays = _review(binaries, rules(rule))
    # A driver must also be signed, a 32-bit file cannot have HIGH_ENTROPY_VA; neither changes the plain checks.
    assert hidden == {*CFG_RESULTS, "blint:cfg", "blint:cfg_32"}
    assert leads["blint:cfg"]["missing_protections"] == ["GUARD_CF"]
    assert leads["blint:cfg"]["message"] == "Missing DLL security characteristics: GUARD_CF"
    reasons = {name: (row["missing_protections"], row["reason"]) for name, row in stays.items()}
    assert reasons == {
        "blint:cfg_nx": (["GUARD_CF", "NX_COMPAT"], "also missing, and not covered by an active exception: NX_COMPAT"),
        "blint:driver": (["FORCE_INTEGRITY", "GUARD_CF"],
                         "also missing, and not covered by an active exception: FORCE_INTEGRITY"),
        "blint:complete": ([], "the file's inspection record shows none of these protections missing"),
        # The second file has the name of one that was inspected, but not its digest.
        **{name: (None, "which protections are missing is unknown: "
                        "the run holds no binary inspection record for this exact file")
           for name in ("blint:unknown", "blint:twin")}}


def test_several_rules_together_cover_a_file_that_lacks_several_protections(binaries) -> None:
    hidden, leads, _ = _review(binaries, rules("pe.guard_cf", "pe.nx_compat"))
    assert hidden == {*CFG_RESULTS, "pe.nx_compat:cfg_nx", "blint:cfg", "blint:cfg_32", "blint:cfg_nx"}
    assert leads["blint:cfg_nx"]["entry_ids"] == ["rule pe.guard_cf", "rule pe.nx_compat"]


def test_naming_the_scanner_rule_itself_hides_all_its_protections(binaries) -> None:
    assert _review(binaries, rules(BUNDLED))[0] == {f"blint:{name}" for name in BINARIES}


@pytest.mark.parametrize("rule", ["pe.guard_cf", "binary_hardening/control_flow"])
def test_a_path_limits_the_rule_to_one_binary_until_the_entry_expires(binaries, rule) -> None:
    listed = {"id": "EX-1", "rules": [rule], "paths": ["bin/cfg.exe"], "expires_on": "2026-06-30"}
    assert _review(binaries, policy(listed))[0] == {"pe.guard_cf:cfg", "blint:cfg"}
    hidden, _, stays = _review(binaries, policy(listed, as_of="2026-07-01"))
    assert not hidden and stays["blint:cfg"]["reason"] == "exception EX-1 expired on 2026-06-30"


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
    broken["risk_exceptions"]["entries"][0]["until"] = "2026-06-30"
    with pytest.raises(MaterialConfigurationChange, match="until"):
        operational_changes(documents[0], broken)

    assert _changed(frozen, configs[0]) == set(RISK_EXCEPTION_JOBS)


def _changed(before, after) -> set[str]:
    return {job_id for job_id in before.jobs if job_config_sha256(before, job_id) != job_config_sha256(after, job_id)}


def test_a_changed_findings_list_touches_only_the_report_jobs(tmp_path, monkeypatch) -> None:
    monkeypatch.delenv(EXCLUSIONS_ENVIRONMENT, raising=False)

    def load(text: str):
        path = tmp_path / "list.toml"
        path.write_text(f"[risk_exceptions]\n{text}\n", encoding="utf-8")
        return load_config(ROOT / "appsec-review.toml", exclusions=path)

    plain = load_config(ROOT / "appsec-review.toml")
    reports = {"job_final_report_publication", "job_detailed_finding_report"}
    one, two = load('findings = ["finding-1"]'), load('findings = ["finding-1", "finding-2"]')
    assert _changed(plain, one) == _changed(one, two) == reports
    with_rule = load('rules = ["pe.guard_cf"]\nfindings = ["finding-1"]')
    assert _changed(one, with_rule) == reports | {"job_inference_security_review"} == set(RISK_EXCEPTION_JOBS)


def test_the_repository_configuration_may_not_hold_the_list(tmp_path) -> None:
    path = tmp_path / "appsec-review.toml"
    path.write_text((ROOT / "appsec-review.toml").read_text(encoding="utf-8")
                    + _toml(tmp_path / "list.toml").read_text(encoding="utf-8"), encoding="utf-8")
    with pytest.raises(ValueError, match="local exclusions file"):
        load_config(path)
