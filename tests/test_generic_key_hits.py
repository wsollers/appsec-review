"""The shared check that tells a literal value from an ordinary code name in a ``generic-api-key`` hit."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from appsec_review.generic_key_hits import KeyHit, key_hit, native_results
from appsec_review.provenance import common_metadata, json_selector, retain_native_output, select_native
from tests.test_native_result_provenance import make_owner


def hit(match: str, rule: str = "generic-api-key") -> dict[str, Any]:
    return {"RuleID": rule, "Match": match, "Secret": "REDACTED"}


@pytest.mark.parametrize(("path", "match", "expected"), [
    # Names assigned to, compared with or passed beside a key-like name.
    ("src/input.cpp", "keyForward = REDACTED;", KeyHit.ORDINARY_CODE),
    ("src/input.cpp", "key == REDACTED ", KeyHit.ORDINARY_CODE),
    ("src/input.h", "KEY_EVENT, REDACTED ", KeyHit.ORDINARY_CODE),
    ("src\\input.CPP", "keyForward = REDACTED;", KeyHit.ORDINARY_CODE),
    ("app/input.py", "key = REDACTED", KeyHit.ORDINARY_CODE),
    # A quoted default given to a declaration macro or function, and a quoted expected value of a self-test.
    ("src/settings.cpp", 'clientSecret, "REDACTED"', KeyHit.LITERAL),
    ("src/settings.cpp", 'secret = "REDACTED"', KeyHit.LITERAL),
    ("src/settings.cpp", "secret = L'REDACTED'", KeyHit.LITERAL),
    ("test/self_test.cpp", 'token == "REDACTED"', KeyHit.LITERAL),
    ("src/web.js", "token = `REDACTED`", KeyHit.LITERAL),
    # The value sits inside a longer string.
    ("src/link.cpp", 'secret=REDACTED"', KeyHit.LITERAL),
    ("src/link.cpp", "user=x;secret=REDACTED;", KeyHit.LITERAL),
    # Files where a value normally has no quotes.
    (".env", "API_KEY = REDACTED", KeyHit.LITERAL),
    ("conf/app.ini", "api_key = REDACTED", KeyHit.LITERAL),
    ("conf/app.yaml", "api_key: REDACTED", KeyHit.LITERAL),
    ("conf/app.properties", "api.key = REDACTED", KeyHit.LITERAL),
    ("tools/deploy.sh", "API_KEY = REDACTED", KeyHit.LITERAL),
    ("LICENSE", "key = REDACTED", KeyHit.LITERAL),
    (None, "key = REDACTED", KeyHit.LITERAL),
    # Nothing to check.
    ("src/input.cpp", "keyForward = K_ARROW_UP;", KeyHit.UNCHECKED),
])
def test_only_an_unquoted_name_in_program_source_is_ordinary_code(path, match, expected) -> None:
    assert key_hit(path, [hit(match)]) is expected


def test_one_literal_among_several_places_keeps_the_hit() -> None:
    assert key_hit("a.cpp", [hit("key = REDACTED;"), hit('key = "REDACTED"')]) is KeyHit.LITERAL
    assert key_hit("a.cpp", [hit("key = REDACTED;"), hit("key == REDACTED ")]) is KeyHit.ORDINARY_CODE


@pytest.mark.parametrize("results", [None, (), ({"RuleID": "generic-api-key"},),
                                     (hit("key = REDACTED;", "private-key"),), ("text",)])
def test_a_hit_that_cannot_be_checked_says_so(results) -> None:
    assert key_hit("a.cpp", results) is KeyHit.UNCHECKED


def observed(root: Path, *matches: str) -> dict[str, Any]:
    """A published gitleaks observation over a retained scanner report."""
    report = root / "report.json"
    report.write_text(json.dumps([hit(match) for match in matches]), encoding="utf-8")
    native = retain_native_output(root, report, parser_identity="fixture-parser/1", complete=True,
                                  native_result_count=len(matches), owner=make_owner(root))
    payload = {"tool_id": "tool-gitleaks", "native_rule_id": "generic-api-key", "category": "secret_detection",
               "native_severity": "UNKNOWN"}
    references = [select_native(native, json_selector(index)).as_dict() for index in range(len(matches))]
    return {**payload, "common": common_metadata(payload, evidence_refs=references, payload_schema="fixture/1")}


def test_native_results_are_read_from_the_retained_report_and_only_while_it_is_unchanged(tmp_path) -> None:
    payload = observed(tmp_path, "key = REDACTED;", "key == REDACTED ")
    found = native_results(tmp_path, payload, {})
    assert [item["Match"] for item in found] == ["key = REDACTED;", "key == REDACTED "]
    assert native_results(tmp_path, {"tool_id": "tool-gitleaks"}, {}) is None

    stored = tmp_path / payload["common"]["evidence_refs"][0]["artifact"]["path"]
    stored.chmod(0o600)
    stored.write_bytes(stored.read_bytes().replace(b"REDACTED;", b"REDACTED "))
    assert native_results(tmp_path, payload, {}) is None
