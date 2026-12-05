import json

import pytest

from appsec_review.identifiable_data import SCHEMA, parse_privacy_catalog
from appsec_review.jobs.job_security_tagging.taxonomy import TaxonomyError, parse_capability_rules

from .helpers import ROOT, taxonomy


def test_a_data_edit_adds_a_category_without_changing_code_or_vocabulary():
    document = json.loads((ROOT / "data/reference/taxonomy/capability-rules.json").read_text())
    document["identifiable_data"]["categories"].append({
        "id": "loyalty-account", "kind": "personal_field", "selectors": {"field": ["customerLoyaltyId"]}})
    vocabulary, _, _ = taxonomy()
    rules = parse_capability_rules(document, "b" * 64, vocabulary)
    category = rules.privacy.match("field", "customerLoyaltyId")
    assert category.tag() == "data:personal-field:loyalty-account"
    assert vocabulary.validate_tag(category.tag(flow=True), "invoked").name == "data"
    assert rules.privacy.match("field", "job_id") is None and rules.privacy.match("field", "price") is None


@pytest.mark.parametrize("bad", [
    {"kind": "potential_upload", "selectors": {"field": ["email"]}},
    {"selectors": {"contents": ["demo"]}},
    {"selectors": {"field": ["sample@example.invalid"]}},
    {"selectors": {"field": ["field", "field"]}},
    {"unexpected": "sensitive example must not be repeated"},
])
def test_catalog_rejects_unknown_ambiguous_or_value_selectors_without_echo(bad):
    row = {"id": "test-category", "kind": "personal_field", "selectors": {"field": ["field"]}, **bad}
    with pytest.raises(ValueError, match="identifiable-data") as error:
        parse_privacy_catalog({"schema": SCHEMA, "categories": [row], "output_classes": ["log_output"]})
    assert "sample@" not in str(error.value) and "sensitive example" not in str(error.value)


def test_unknown_catalog_version_or_cross_category_collision_is_rejected():
    document = json.loads((ROOT / "data/reference/taxonomy/capability-rules.json").read_text())
    catalog = document["identifiable_data"]
    with pytest.raises(ValueError, match="envelope"):
        parse_privacy_catalog({**catalog, "schema": "identifiable-data/999"})
    catalog["categories"].append({"id": "different", "kind": "personal_field", "selectors": {"field": ["email"]}})
    with pytest.raises(TaxonomyError, match="ambiguous"):
        parse_capability_rules(document, "b" * 64, taxonomy()[0])
