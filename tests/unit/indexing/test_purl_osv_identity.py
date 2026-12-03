"""Focused unit tests for PURL -> OSV identity normalization in products.py."""
from __future__ import annotations

import pytest

from appsec_review.indexing.products import _purl_osv_identity


@pytest.mark.parametrize(
    ("purl", "expected"),
    [
        (
            "pkg:github/actions/checkout@v7.0.1",
            ("GitHub Actions", "actions/checkout", "purl-ecosystem-and-name"),
        ),
        (
            "pkg:github/github/codeql-action@v4#analyze",
            ("GitHub Actions", "github/codeql-action", "purl-ecosystem-and-name"),
        ),
        (
            "pkg:github/msys2/setup-msys2@v2.33.0",
            ("GitHub Actions", "msys2/setup-msys2", "purl-ecosystem-and-name"),
        ),
        (
            "pkg:github/checkout@v1",
            (None, "fallback", "malformed-purl"),
        ),
        (
            "pkg:maven/org.apache.logging.log4j/log4j-core@2.17.1",
            ("Maven", "org.apache.logging.log4j:log4j-core", "purl-ecosystem-and-name"),
        ),
        (
            "pkg:npm/%40types/node@20.11.0",
            ("npm", "@types/node", "purl-ecosystem-and-name"),
        ),
        (
            "pkg:pypi/My_Package.Name@1.2.3",
            ("PyPI", "My_Package.Name", "purl-ecosystem-and-name"),
        ),
    ],
)
def test_purl_osv_identity_maps_github_actions_and_standard_ecosystems(
    purl: str,
    expected: tuple[str | None, str | None, str],
) -> None:
    assert _purl_osv_identity(purl, fallback_name="fallback") == expected
