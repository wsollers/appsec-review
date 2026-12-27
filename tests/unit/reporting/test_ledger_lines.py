"""Ledger events whose text holds a Unicode line separator are read whole."""

import json

import pytest

from appsec_review.reporting.sources import RunReader

SEPARATORS = ("\u2028", "\u2029", "\u0085")


@pytest.mark.parametrize("separator", SEPARATORS, ids=["u2028", "u2029", "u0085"])
def test_ledger_event_with_a_unicode_line_separator_is_kept(tmp_path, separator):
    statement = f"first{separator}second"
    event = {
        "kind": "claim_proposed",
        "subject_id": "claim-1",
        "body": {"claim": {"claim_id": "claim-1", "statement": statement}},
    }
    shard = tmp_path / "data/jobs/job_inference_security_review/attempts/1/steps/s/tasks/t/ledger.jsonl"
    shard.parent.mkdir(parents=True)
    shard.write_text(json.dumps(event, ensure_ascii=False) + "\n", encoding="utf-8")

    reader = RunReader(tmp_path)
    ledger = reader.ledger()

    assert ledger.claims["claim-1"]["statement"] == statement
    assert reader.gaps == []
