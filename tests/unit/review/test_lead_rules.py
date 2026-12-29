from __future__ import annotations

import pytest

from appsec_review.review import lead_rules
from appsec_review.review.lead_rules import rule_tags
from appsec_review.review.models import IntegrityError


@pytest.mark.parametrize("scanner, rule, cert, first, among", [
    ("tool-clang-static-analysis", "clang-analyzer-unix.Malloc", (), "cwe:401", "cert-c:mem30-c"),
    ("tool-clang-static-analysis", "bugprone-narrowing-conversions", (), "cwe:190", "cert-c:flp34-c"),
    # Two names of one check. What CERT rule 50 is about (random numbers) comes before its name, a C++ rule.
    ("tool-clang-static-analysis", "cert-msc30-c,cert-msc50-cpp", (), "cwe:327", "cert-cpp:msc50-cpp"),
    ("tool-cppcheck", "uninitMemberVarNoCtor", (), "cwe:457", "cwe:457"),
    ("infer", "NULLPTR_DEREFERENCE", (), "cwe:476", "cwe:476"),
    ("codeql", "cpp/cert/some-rule", ("cert-cpp:exp55-cpp",), "cert-cpp:exp55-cpp", "cert-cpp:exp55-cpp"),
])
def test_a_rule_stands_for_the_weakness_its_catalogue_names(scanner, rule, cert, first, among) -> None:
    tags = rule_tags(scanner, rule, cert)
    assert tags[0] == first and among in tags
    assert len(tags) == len(set(tags))


@pytest.mark.parametrize("scanner, rule", [
    ("tool-clang-static-analysis", "bugprone-easily-swappable-parameters"),
    ("tool-cppcheck", "NULLPTR_DEREFERENCE"),            # Infer's name for it says nothing about a Cppcheck rule
    ("semgrep", "banned-function-review"),
])
def test_an_unknown_rule_stands_for_nothing(scanner, rule) -> None:
    assert rule_tags(scanner, rule) == ()


def test_a_changed_catalogue_is_refused(monkeypatch) -> None:
    path, _digest = lead_rules._RULE_CWE
    with pytest.raises(IntegrityError, match="pinned SHA-256"):
        lead_rules._document(path, "0" * 64)
