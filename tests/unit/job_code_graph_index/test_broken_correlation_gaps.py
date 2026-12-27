"""The totals of broken SARIF correlations survive every bound on the gap text."""
from __future__ import annotations

from appsec_review.graph.contract import Coverage, Family
from appsec_review.graph.normalize import CoverageRow
from appsec_review.jobs.job_code_graph_index import scopes as s

SUMMARY = {
    "code_flows": 400,
    "broken_breakdown": {
        "reasons": {"sink_unmatched": 300, "no_path": 40}, "neither_endpoint": 120,
        "mismatch": {"count": 90, "reasons": {"sink_unmatched": 50, "no_path": 40},
                     "rules": {"cpp/uncontrolled-allocation-size": 90}},
        "rule_not_modelled": {"count": 250, "rules": {f"cpp/rule-{n}": 34 - n for n in range(8)} | {"cpp/last": 6}},
    },
}


def test_totals_come_first_and_separate_unmodelled_rules_from_mismatches() -> None:
    row = CoverageRow("scope", Family.DATAFLOW_PATH, Coverage.COMPLETE, ("omitted_paths: " + "x" * 5000,), 3, {})
    noted = s.with_gaps(row, ["sarif_correlation_broken: observation o code_flow 0.0: no_path"],
                        counts=s.broken_correlation_counts(SUMMARY), first=s.broken_correlation_gaps(SUMMARY))
    assert noted.status is Coverage.PARTIAL
    assert noted.gaps[0] == (
        "sarif_correlation_broken: 340 of 400 code flows have no graph path, 250 from rules the graph does not "
        "model and 90 mismatches of modelled rules (sink_unmatched 50, no_path 40)")
    assert len(noted.gaps[0]) < 260  # the length a database card shows of one gap
    assert noted.gaps[1] == "sarif_correlation_mismatch: flows by rule: cpp/uncontrolled-allocation-size 90"
    assert noted.gaps[2].startswith("sarif_rule_not_modelled: flows by rule: cpp/rule-0 34, ")
    assert noted.gaps[2].endswith(", 3 more with 61")
    assert noted.counts == {"sarif_correlation_broken": 340, "sarif_correlation_mismatch": 90,
                            "sarif_rule_not_modelled": 250, "sarif_neither_endpoint": 120,
                            "sarif_sink_unmatched": 300, "sarif_no_path": 40}


def test_a_scope_without_broken_flows_gets_no_gap() -> None:
    summary = {"code_flows": 2, "broken_breakdown": {
        "reasons": {}, "neither_endpoint": 0, "mismatch": {"count": 0, "reasons": {}, "rules": {}},
        "rule_not_modelled": {"count": 0, "rules": {}}}}
    assert s.broken_correlation_gaps(summary) == [] and s.broken_correlation_counts(summary) == {}
