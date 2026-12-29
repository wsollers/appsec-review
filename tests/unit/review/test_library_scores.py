"""Known library vulnerabilities: the published CVSS score decides, KEV keeps them high, and no score stays in scope."""
from __future__ import annotations

from typing import Any

import pytest

from appsec_review.config.vetting import VettingSettings
from appsec_review.jobs.job_dependency_intelligence.native_advisories import observation_records
from appsec_review.review.advisories import context_for
from appsec_review.review.library_scores import (
    LibraryVulnerability, PublishedCvss, from_advisory_context, from_library_row, from_observation, library_score,
    library_scores, scoring_issue,
)

VECTOR = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"


def _row(base: Any = 9.8, *, kev: Any = None, binary: str = "bin/app", vector: str | None = VECTOR) -> dict[str, Any]:
    return {"id": f"CVE-2020-1:zlib:{binary}", "cve_id": "CVE-2020-1", "library": "zlib", "version": "1.2.11",
            "binary": binary, "status": "present_reachability_unknown", "description": "A write outside the buffer.",
            "score": {"cvss_base": base, "cvss_vector": vector, "cvss_version": "3.1", "cvss_source": "nvd",
                      "kev": kev, "weaknesses": ["CWE-787", "CWE-20"]}}


def _nvd(cve: str, *scores: tuple[str, float], status: str = "Analyzed") -> dict[str, Any]:
    return {"cve_id": cve, "status": status, "description": f"About {cve}.", "cwes": ["CWE-79"],
            "cvss": [{"family": "cvss", "version": version, "vector": VECTOR, "base_score": base}
                     for version, base in scores]}


def _fact(*nvd: dict[str, Any], cves: tuple[str, ...], listed: bool = False, withdrawn: str | None = None,
          gaps: tuple[str, ...] = (), advisory: str = "GHSA-1") -> dict[str, Any]:
    return {"fact_id": f"fact-{advisory}", "gaps": list(gaps), "result": {
        "advisory": advisory, "package": "left", "version": "1.0", "cve_ids": list(cves), "nvd": list(nvd),
        "kev": [{"cve_id": cve, "listed": listed} for cve in cves], "epss": [],
        "intelligence": {"advisory_known": True, "summary": "Summary.", "withdrawn": withdrawn}}}


def _context_score(*facts: dict[str, Any]) -> Any:
    context = context_for(facts)
    assert context is not None
    return library_score(from_advisory_context("lead-1", context))


def _in_scope(score: Any) -> bool:
    return VettingSettings().admits(score.floor, score.ceiling)


@pytest.mark.parametrize(("base", "level"), [(10.0, "critical"), (9.0, "critical"), (8.9, "high"), (7.0, "high"),
                                             (6.9, "medium"), (4.0, "medium"), (3.9, "low"), (0.1, "low"), (0.0, "info")])
def test_the_published_score_decides(base: float, level: str) -> None:
    score = library_score(from_library_row(_row(base, kev={"listed": False})))
    assert (score.status, score.floor, score.ceiling, score.model) == ("scored", level, level, None)
    assert "CVE-2020-1: CVSS 3.1" in score.reason and "not in KEV" in score.reason


@pytest.mark.parametrize("base", [None, "9.8", True, -1.0, 10.1, float("nan"), float("inf")])
@pytest.mark.parametrize("kev", [None, {"listed": True}])
def test_without_a_usable_score_it_stays_in_scope(base: Any, kev: Any) -> None:
    score = library_score(from_library_row(_row(base, kev=kev)))
    assert (score.status, score.floor, score.ceiling) == ("unscored", None, None)
    assert _in_scope(score) and "no usable CVSS score for CVE-2020-1" in score.reason


def test_a_zero_without_a_vector_is_no_score() -> None:
    assert library_score(from_library_row(_row(0.0, vector=None))).status == "unscored"


def test_kev_is_never_below_high() -> None:
    low = library_score(from_library_row(_row(3.1, kev={"listed": True})))
    assert (low.floor, low.ceiling) == ("high", "high") and "listed in KEV" in low.reason
    assert library_score(from_library_row(_row(9.8, kev={"listed": True}))).floor == "critical"
    unknown = library_score(from_library_row(_row(3.1)))
    assert unknown.floor == "low" and "KEV not checked" in unknown.reason


def test_the_native_lookup_record() -> None:
    match = {"component": "zlib@1.2.11", "name": "zlib", "version": "1.2.11", "vendor": "zlib", "product": "zlib",
             "cve_id": "CVE-2020-1", "confidence": "canonical", "matched_row": {}, "dependency_ids": [], "severity": "MEDIUM",
             "cvss_score": 5.5, "cvss_version": "3.1", "cvss_vector": VECTOR, "severity_source": "NVD",
             "description": "A crash.", "known_exploited": False}
    def score(**change: Any) -> Any:
        payload = observation_records({"matches": [{**match, **change}], "components": []}, {})[0]["payload"]
        return library_score(from_observation("obs-1", payload))

    assert (score().issue_id, score().floor) == ("obs-1", "medium")
    assert "KEV not checked" in score().reason          # its False may mean that there was no list
    assert score(known_exploited=True).floor == "high"
    assert score(cvss_score=None).status == "unscored"


def test_sources_that_disagree_give_a_range_and_the_worst_cve_counts() -> None:
    split = _context_score(_fact(_nvd("CVE-1", ("2.0", 10.0), ("3.1", 5.3), ("3.1", 8.1)), cves=("CVE-1",)))
    assert (split.floor, split.ceiling) == ("medium", "high") and _in_scope(split)
    several = _context_score(_fact(_nvd("CVE-1", ("3.1", 3.0)), _nvd("CVE-2", ("4.0", 7.5)), cves=("CVE-1", "CVE-2")))
    assert (several.floor, several.ceiling) == ("high", "high")
    assert _context_score(_fact(_nvd("CVE-1", ("2.0", 5.0)), cves=("CVE-1",))).floor == "medium"


@pytest.mark.parametrize("fact", [
    _fact(_nvd("CVE-1", ("3.1", 5.0)), cves=("CVE-1", "CVE-2")),
    _fact(_nvd("CVE-1", ("3.1", 5.0)), _nvd("CVE-2", ("3.1", 5.0), status="Rejected"), cves=("CVE-1", "CVE-2")),
    _fact(_nvd("CVE-1", ("3.1", 5.0)), cves=("CVE-1",), gaps=("truncated: 2 CVE alias(es) beyond the bound",)),
    _fact(_nvd("CVE-1", ("3.1", 5.0)), cves=("CVE-1",), withdrawn="2024-01-01"),
    _fact(cves=()),
], ids=["cve_without_score", "rejected_cve", "cves_left_out", "withdrawn", "no_cve"])
def test_a_record_with_an_unknown_part_is_not_rated_low(fact: dict[str, Any]) -> None:
    score = _context_score(fact)
    assert score.status == "unscored" and _in_scope(score)


def test_an_unknown_part_cannot_hide_a_critical_score_and_a_withdrawn_duplicate_does_not_count() -> None:
    assert _context_score(_fact(_nvd("CVE-1", ("3.1", 9.8)), cves=("CVE-1", "CVE-2"))).floor == "critical"
    live = _fact(_nvd("CVE-1", ("3.1", 5.0)), cves=("CVE-1",))
    gone = _fact(cves=(), withdrawn="2024-01-01", advisory="GHSA-2")
    assert _context_score(live, gone).floor == "medium"


@pytest.mark.parametrize("binary", ["bin/linux/libapp.so", "bin\\win64\\app.exe"])
def test_the_issue_record_holds_the_facts(binary: str) -> None:
    item = from_library_row(_row(kev={"listed": True}, binary=binary))
    issue = scoring_issue(item)
    assert (issue.issue_id, issue.weakness) == (f"CVE-2020-1:zlib:{binary}", "CWE-20")
    assert issue.statement == "zlib 1.2.11 matches CVE-2020-1. A write outside the buffer."
    assert f"Linked into: {binary}" in issue.reasoning and VECTOR in issue.reasoning and "KEV" in issue.reasoning
    assert set(library_scores([item])) == {issue.issue_id}


def test_an_issue_id_may_appear_only_once() -> None:
    item = LibraryVulnerability("a", "zlib", None, ("CVE-1",), cvss=(PublishedCvss("CVE-1", 5.0),))
    with pytest.raises(ValueError, match="twice"):
        library_scores([item, item])
