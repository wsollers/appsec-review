"""Which rules of a CodeQL set run, and how the choice is recorded."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest

from appsec_review.codeql import query_policy as policy
from appsec_review.config.codeql import _LANGUAGES, _minimum_query_level
from appsec_review.config.loader import _apply_local_exclusions, local_exclusions_keys
from appsec_review.config.operational import MaterialConfigurationChange, operational_changes
from appsec_review.jobs.job_codeql_analysis import job as codeql_job

ROOT = Path(__file__).resolve().parents[3]
RULES = policy.load_rule_list(ROOT / policy.RULE_LIST_PATH)


def _header(*lines: str, newline: str = "\n") -> str:
    return newline.join(["/**", *(f" * {line}" for line in ("@id x/rule", *lines)), " */", "import cpp", ""])


@pytest.mark.parametrize(("lines", "expected"), [
    (("@kind problem", "@security-severity 9.0"), "CRITICAL"),
    (("@kind path-problem", "@security-severity 8.9"), "HIGH"),
    (("@kind problem", "@security-severity 7.0"), "HIGH"),
    (("@kind problem", "@security-severity 6.9"), "MEDIUM"),
    (("@kind problem", "@security-severity 4.0"), "MEDIUM"),
    (("@kind problem", "@security-severity 3.9"), "LOW"),
    (("@kind problem", "@security-severity 0.0"), "UNRATED"),
    (("@kind problem", "@tags correctness", "      external/cert/severity/high"), "HIGH"),
    (("@kind problem", "@security-severity 5.0", "@tags external/cert/severity/high"), "MEDIUM"),
    (("@kind problem", "@problem.severity error", "@tags maintainability"), "UNRATED"),
    (("@kind diagnostic", "@tags successfully-extracted-files"), "DIAGNOSTIC"),
    (("@kind metric", "@tags summary", "      telemetry"), "DIAGNOSTIC"),
    (("@kind problem", "@security-severity high"), "UNREADABLE"),
    (("@name No kind",), "UNREADABLE"),
])
def test_a_rule_is_rated_from_its_own_metadata(lines, expected) -> None:
    assert policy.rate(policy.metadata(_header(*lines))) == expected
    assert policy.rate(policy.metadata("\ufeff" + _header(*lines, newline="\r\n"))) == expected


def test_a_header_is_found_after_ordinary_comments_and_ends_before_the_code() -> None:
    text = "// licence\n/* more */\n" + _header("@description spans", "             lines", "@kind problem")
    values = policy.metadata(text + "/** @security-severity 9.9 */")
    assert values == {"id": "x/rule", "description": "spans lines", "kind": "problem"}


def test_selection_keeps_diagnostics_and_unreadable_rules_and_records_the_rest(tmp_path) -> None:
    named = RULES["cpp"][0]["id"]
    files = {"High.ql": _header("@kind problem", "@security-severity 7.5"),
             "Quality.ql": _header("@kind problem"), "Lines.ql": _header("@kind metric"), "Odd.ql": "select 1",
             "Named.ql": _header("@kind problem", "@tags external/cert/severity/high").replace("x/rule", named),
             "Longer.ql": _header("@kind problem", "@tags external/cert/severity/high").replace("x/rule", named + "-2")}
    for name, text in files.items():
        (tmp_path / name).write_text(text, encoding="utf-8")
    paths = [*(str(tmp_path / name) for name in files), r"C:\pack\rules\Gone.ql"]
    keep, record = policy.select(paths, policy.build_policy("HIGH", "cpp", RULES))
    assert [path.replace("\\", "/").rsplit("/", 1)[1] for path in keep] == [
        "High.ql", "Lines.ql", "Odd.ql", "Longer.ql", "Gone.ql"]
    assert [(item["rule"], item["reason"]) for item in record["left_out"]] == [
        ("x/rule", "below_minimum_level"), (named, "excluded_by_name")]
    assert record["left_out"][1]["explanation"] == RULES["cpp"][0]["reason"]
    assert record["unreadable_metadata"][1] == "pack/rules/Gone"
    everything, record = policy.select(paths, policy.build_policy("ALL", "cpp", RULES))
    assert everything == paths and not record["left_out"]


def test_a_record_made_under_another_policy_is_refused(tmp_path) -> None:
    path, high = tmp_path / policy.SELECTION_NAME, policy.build_policy("HIGH", "cpp", RULES)
    path.write_text(policy.json.dumps(policy.select([], high)[1]))
    assert policy.load_selection(path, high)["minimum_level"] == "HIGH"
    for other in (policy.build_policy("LOW", "cpp", RULES), policy.build_policy("HIGH", "cpp", {})):
        with pytest.raises(ValueError, match="does not match"):
            policy.load_selection(path, other)


def test_threat_models_reach_the_policy_the_record_and_the_summary_of_a_language_that_has_them(tmp_path) -> None:
    plain, local = policy.build_policy("HIGH", "csharp", RULES), policy.build_policy("HIGH", "csharp", RULES, ["file"])
    assert local == {**plain, "threat_models": ["file"]} and "threat_models" not in plain
    with pytest.raises(ValueError, match="threat models must be a list"):
        policy.build_policy("HIGH", "csharp", RULES, ["remote"])
    path = tmp_path / policy.SELECTION_NAME
    path.write_text(policy.json.dumps(policy.select([], local)[1]))
    assert policy.scope_summary(policy.load_selection(path, local))["threat_models"] == ["file"]
    with pytest.raises(ValueError, match="does not match"):
        policy.load_selection(path, plain)


@pytest.mark.parametrize("language", ["cpp", "csharp", "java", "javascript", "python"])
def test_only_csharp_analysis_gets_the_configured_threat_models(tmp_path, monkeypatch, language) -> None:
    seen: list[tuple] = []
    monkeypatch.setattr(codeql_job.query_policy, "build_policy", lambda *a: seen.append(a[1:2] + a[3:]) or {})
    settings = SimpleNamespace(minimum_codeql_query_level="HIGH", csharp_threat_models=("file",))
    codeql_job._scope_query_policy(settings, language)
    assert seen == [(language, ("file",) if language == "csharp" else ())]


def test_the_policy_is_part_of_the_query_identity() -> None:
    settings = SimpleNamespace(result_limit=1, sarif_bytes_limit=1, max_paths=1, threads=1, ram_mb=1)
    profile = {"query_id": "q", "kind": "default", "query_pack": "p", "query_pack_version": "1",
               "query_suite": "s", "query_suite_sha256": "a", "query_pack_sha256": "b", "query_lock_sha256": "c"}

    def identity(value) -> str:
        return codeql_job._query_identity({"database_identity": "d"}, profile, settings, policy=value)

    high = policy.build_policy("HIGH", "cpp", RULES)
    fewer = policy.build_policy("HIGH", "cpp", {"cpp": RULES["cpp"][1:]})
    assert len({identity(value) for value in (None, high, fewer, policy.build_policy("ALL", "cpp", RULES))}) == 4
    other_language = {**RULES, "java": [{**RULES["cpp"][0], "id": "java/x"}]}
    assert identity(policy.build_policy("HIGH", "cpp", other_language)) == identity(high)


def test_the_level_defaults_to_high_and_is_validated() -> None:
    assert (_minimum_query_level(None), _minimum_query_level("medium"), _minimum_query_level("All")) == (
        "HIGH", "MEDIUM", "ALL")
    for value in ("", "SEVERE", 7, True):
        with pytest.raises(ValueError, match="minimum_codeql_query_level must be one of CRITICAL"):
            _minimum_query_level(value)


def test_the_host_file_sets_the_level_and_an_existing_run_admits_it() -> None:
    host = {"jobs": {"job_codeql_analysis": {"settings": {"minimum_codeql_query_level": "critical"}}}}
    assert local_exclusions_keys(host) == ("jobs.job_codeql_analysis.settings.minimum_codeql_query_level",)
    host_bad = {"jobs": {"job_codeql_analysis": {"settings": {"minimum_codeql_query_level": "worst"}}}}
    with pytest.raises(ValueError, match="must be one of"):
        local_exclusions_keys(host_bad)
    before = {"jobs": {"job_codeql_analysis": {"settings": {"threads": 2}}}}
    after = {"jobs": {"job_codeql_analysis": {"settings": {"threads": 2}}}}
    _apply_local_exclusions(after, host)
    assert after["jobs"]["job_codeql_analysis"]["settings"]["minimum_codeql_query_level"] == "critical"
    changes = operational_changes(before, after)
    assert [(item["path"], item["after"]) for item in changes] == [
        (["settings", "minimum_codeql_query_level"], "critical")]
    after["jobs"]["job_codeql_analysis"]["settings"]["minimum_codeql_query_level"] = "worst"
    with pytest.raises(MaterialConfigurationChange):
        operational_changes(before, after)


def test_the_rule_list_covers_every_language_and_matches_the_document() -> None:
    assert set(RULES) == _LANGUAGES
    text = (ROOT / "docs/operations/codeql-rule-triage.md").read_text(encoding="utf-8")
    for language, entries in RULES.items():
        section = text.split(f"(`{language}`)\n", 1)[1].split("\n### ", 1)[0].split("\n## ", 1)[0]
        rows = [line for line in section.splitlines() if line.startswith("| `")]
        assert rows == [f"| `{item['id']}` | {item.get('standard', '')} | {item['severity']} | "
                        f"{item['category']} | {item['reason']} |" for item in entries]
        assert entries or "None so far." in section
