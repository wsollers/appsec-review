"""Decision accounting over inert, in-memory records only."""

from copy import deepcopy

import pytest

from appsec_review.reporting.decision_grades import grade_decisions, trace_summary


def _item(identity: str, klass: str, *matches: str) -> dict:
    return {"id": identity, "class": klass, "claims": [{"claim_id": match} for match in matches]}


def _label(identity: str, outcome: str, claim_id: str | None = None) -> dict:
    return {"id": identity, "outcome": outcome, "claim_id": claim_id, "reference": f"audit:7#{identity}"}


def test_neither_a_mechanical_hit_nor_silence_supplies_a_judgment() -> None:
    items = [
        {**_item("C", "true_positive_code", "reported"), "outcome": "hit", "reported": True},
        {**_item("B", "fixed_code"), "stage": "correctly_passed"},
        _item("A", "fixed_code"),
    ]
    labels = [_label("A", "grounded_negative")]
    result = grade_decisions(items, labels, claim_ids={"reported"}, published_claim_ids={"reported"})

    assert [(row["id"], row["outcome"]) for row in result["items"]] == [
        ("A", "grounded_negative"), ("B", "unlabelled"), ("C", "unlabelled"),
    ]
    assert result["by_class"]["fixed_code"]["unlabelled"] == 1
    assert result["by_class"]["fixed_code"]["grounded_negative"] == 1
    assert result["counts"]["grounded_positive"] == 0
    assert result["counts"]["unlabelled"] == 2
    assert result["items"][2]["claim_id"] is None
    assert result["items"][2]["claim_overlaps"] is None


def test_site_disagreement_is_visible_without_reassigning_the_human_link() -> None:
    items = [
        _item("A", "true_positive_dependency", "other", "draft"),
        _item("B", "false_positive", "other"),
        _item("C", "true_positive_code", "linked"),
    ]
    labels = [
        _label("B", "unsupported_positive", "other"),
        _label("C", "grounded_positive", "linked"),
        _label("A", "grounded_positive", "linked"),
    ]
    before = deepcopy((items, labels))
    result = grade_decisions(
        items, labels, claim_ids={"linked", "other", "draft"}, published_claim_ids={"other", "linked"}
    )
    assert (items, labels) == before
    a, b, c = result["items"]
    assert a["claim_id"] == "linked" and a["claim_overlaps"] is False
    assert a["reference"] == "audit:7#A"
    assert a["published_site_claim_ids"] == ["other"]
    assert a["unlinked_site_claim_ids"] == ["draft", "other"]
    assert b["claim_overlaps"] is True and b["unlinked_site_claim_ids"] == []
    assert c["claim_overlaps"] is True
    assert result["counts"]["grounded_positive"] == 2
    assert result["by_class"]["false_positive"]["unsupported_positive"] == 1
    assert sum(result["counts"].values()) == 3


def test_explicit_nonpositive_outcomes_are_distinct_even_without_a_report() -> None:
    outcomes = ("justified_abstention", "unsupported_negative", "unresolved", "not_assessed", "missing_final")
    items = [_item(outcome, "fixed_dependency") for outcome in outcomes]
    labels = [_label(outcome, outcome, "draft" if outcome == "unresolved" else None) for outcome in outcomes]
    result = grade_decisions(items, labels, claim_ids={"draft"}, published_claim_ids=None)
    assert all(result["counts"][outcome] == 1 for outcome in outcomes)
    assert all(row["published_site_claim_ids"] is None for row in result["items"])
    assert result["counts"]["grounded_negative"] == 0


@pytest.mark.parametrize("outcome", ["grounded_positive", "unsupported_positive"])
@pytest.mark.parametrize(
    "published", [None, frozenset(), frozenset({"other"})], ids=["absent", "empty", "other"]
)
def test_only_publication_of_the_exact_link_permits_a_positive(outcome, published) -> None:
    with pytest.raises(ValueError, match="published claim_id"):
        grade_decisions(
            [_item("A", "true_positive_code", "other")],
            [_label("A", outcome, "draft")],
            claim_ids={"draft", "other"},
            published_claim_ids=published,
        )


@pytest.mark.parametrize(
    "patch",
    [
        {"id": "foreign"}, {"outcome": "unlabelled"}, {"outcome": "grounded_positive", "claim_id": "p"},
        {"claim_id": "absent"}, {"claim_id": "p"}, {"claim_id": []}, {"extra": True},
        {"reference": ""}, {"reference": "not\na-reference"}, {"reference": "x" * 257 + " "},
    ],
    ids=["foreign", "reserved", "class", "unknown", "published", "type", "extra", "blank", "lines", "suffix"],
)
def test_rejects_foreign_contradictory_or_malformed_labels(patch) -> None:
    with pytest.raises(ValueError):
        grade_decisions(
            [_item("A", "false_positive")],
            [{**_label("A", "grounded_negative"), **patch}],
            claim_ids={"p"},
            published_claim_ids={"p"},
        )


def test_rejects_duplicate_rows_and_missing_fields() -> None:
    item, label = _item("A", "fixed_code"), _label("A", "grounded_negative")
    for items, labels in (([item, item], []), ([item], [label, label]), ([item], [{"id": "A"}])):
        with pytest.raises(ValueError):
            grade_decisions(items, labels, claim_ids=set(), published_claim_ids=set())


def test_publication_without_a_projected_claim_is_inconsistent() -> None:
    with pytest.raises(ValueError, match="projection"):
        grade_decisions(
            [_item("A", "true_positive_code")],
            [_label("A", "grounded_positive", "unprojected")],
            claim_ids=set(),
            published_claim_ids={"unprojected"},
        )


def _trace(identity: str, **statuses: str) -> dict:
    return {
        "id": identity,
        "fact_reference": f"audit:{identity}#fact",
        "reviewer_opportunity": {"status": "YES", "reference": "audit:opportunity"},
        "publication_justified": {"status": "NO", "reference": "audit:publication"},
        "boundaries": {
            name: {"status": status, "reference": f"audit:{name}"} for name, status in statuses.items()
        },
    }


def test_trace_distinguishes_first_evidenced_no_from_attributable_break() -> None:
    grades = [
        {"id": "C", "class": "fixed_code"},
        {"id": "B", "class": "false_positive"},
        {"id": "A", "class": "fixed_code", "outcome": "unlabelled"},
    ]
    traces = [
        _trace("B", delivered="NO", assigned="NOT_APPLICABLE", eligible="YES", evidence_existed="NO"),
        _trace("A", cited="NO", eligible="YES", delivered="NO", evidence_existed="NO"),
    ]
    before = deepcopy((grades, traces))
    result = trace_summary(grades, traces)
    assert (grades, traces) == before
    a, b, c = result["items"]
    assert [a["id"], b["id"], c["id"]] == ["A", "B", "C"]
    assert a["first_break"] == "unknown" and a["first_evidenced_no"] == "evidence_existed"
    assert a["later_no"] == ["delivered", "cited"]
    assert a["boundaries"]["assigned"] == {"status": "UNKNOWN", "reference": None}
    assert b["first_break"] == b["first_evidenced_no"] == "evidence_existed"
    assert b["later_no"] == ["delivered"]
    assert c["first_break"] == "unknown" and c["first_evidenced_no"] is None and c["later_no"] == []
    assert c["fact_reference"] is None and c["reviewer_opportunity"]["status"] == "UNKNOWN"
    assert result["counts"]["fixed_code"]["unknown"] == 2
    assert result["counts"]["false_positive"]["evidence_existed"] == 1
    assert sum(sum(row.values()) for row in result["counts"].values()) == 3


@pytest.mark.parametrize(
    ("status", "expected"),
    [("YES", "none"), ("NOT_APPLICABLE", "not_applicable"), ("UNKNOWN", "unknown")],
)
def test_trace_without_a_no_distinguishes_completion_from_missing_coverage(status, expected) -> None:
    trace = _trace(
        "A", eligible=status, assigned=status, evidence_existed=status, permitted=status,
        offered_or_requested=status, delivered=status, interpreted=status, cited=status,
        independently_reviewed=status, final_recorded=status, semantic_match="NOT_APPLICABLE",
    )
    row = trace_summary([{"id": "A", "class": "true_positive_code"}], [trace])["items"][0]
    assert row["first_break"] == expected and row["first_evidenced_no"] is None
    assert row["publication_justified"] == trace["publication_justified"]
    assert row["boundaries"] == trace["boundaries"]


@pytest.mark.parametrize(
    "patch",
    [
        {"id": "other"},
        {"first_break": "eligible"},
        {"fact_reference": "free text"},
        {"reviewer_opportunity": {"status": "YES"}},
        {"publication_justified": {"status": "NO", "reference": "audit:1", "reason": "extra"}},
        {"boundaries": {"other": {"status": "YES", "reference": "audit:1"}}},
        {"boundaries": {"eligible": {"status": "MAYBE", "reference": "audit:1"}}},
        {"boundaries": {"assigned": {"status": "UNKNOWN", "reference": None}}},
    ],
    ids=["foreign", "extra", "fact", "missing-ref", "extra-key", "boundary", "status", "null-ref"],
)
def test_trace_rejects_foreign_rows_and_malformed_attestations(patch) -> None:
    with pytest.raises(ValueError):
        trace_summary([{"id": "A", "class": "fixed_dependency"}], [{**_trace("A"), **patch}])


def test_trace_rejects_duplicate_rows_even_when_they_agree() -> None:
    with pytest.raises(ValueError, match="duplicate trace"):
        trace_summary([{"id": "A", "class": "fixed_code"}], [_trace("A"), _trace("A")])
