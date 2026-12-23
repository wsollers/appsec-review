"""What the decision page says about known vulnerabilities of a library is exactly what the run looked up."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import replace
from typing import Any

import pytest

from appsec_review.jobs.job_dependency_intelligence.native_advisories import lookup, select_components
from appsec_review.lean.determination.model import Package
from appsec_review.reporting.linked_page import render_markdown
from appsec_review.reporting.suite.lean_determination import LeanDecisions, LibraryCopy
from appsec_review.reporting.suite.lean_determination_pages import Places, decision_page
from appsec_review.reporting.suite.library_advisories import LibraryAdvisories, LookupState
from tests.unit.job_dependency_intelligence.test_native_advisories import (  # noqa: F401
    BOUNDS,
    _connection,
    snapshot,
)

from .published import PNG, full_run


def dependency(name: str, version: str | None, folder: str | None, **changes: Any) -> dict[str, Any]:
    return {"dependency_id": f"dep-{name}", "name": name, "version": version, "domain": "target",
            "purl": f"pkg:generic/{name}@{version}" if version else None, "package_root": folder,
            "repository": None, "resolution_basis": "linker_evidence", **changes}


ROWS = (dependency("bzip2", "1.0.6", "third_party/bzip2"), dependency("cjson", "1.7.16", "third_party/cjson"),
        dependency("lz4", "1.9.4", "third_party/lz4"), dependency("nameless", "2.0", "third_party/nameless"),
        dependency("oldlz4", None, "third_party/oldlz4"), dependency("zlib", "1.3", "third_party/zlib"))


@pytest.fixture
def advisories(snapshot: Mapping[str, Any]) -> LibraryAdvisories:  # noqa: F811
    """The answers from a lookup that the real code made in a small database."""
    components, _, _ = select_components(list(ROWS), BOUNDS)
    found = lookup(_connection(snapshot), components, BOUNDS)
    return LibraryAdvisories({"dependencies": list(ROWS)}, found)


def bundled(name: str, version: str) -> LibraryCopy:
    return LibraryCopy(bundled=replace(PNG, name=name, version=version, path=f"third_party/{name}"))


def test_known_none_found_and_not_looked_up_stay_apart(advisories: LibraryAdvisories) -> None:
    known = advisories.about(bundled("bzip2", "1.0.6"))
    assert known.state is LookupState.KNOWN and "CVE-2016-3189, CVE-2019-12900" in known.detail
    other = advisories.about(bundled("cjson", "1.7.16"))
    assert other.state is LookupState.KNOWN
    assert "from another vendor, so less certain: CVE-2023-50471, CVE-2025-57052" in other.detail
    nothing = advisories.about(bundled("nameless", "2.0"))
    assert nothing.state is LookupState.NONE_FOUND
    assert nothing.detail == "Looked up, none found. The advisory data has no product named nameless."


@pytest.mark.parametrize(("name", "version", "why"), [
    ("lz4", "1.9.4", "could not be compared with this version, CVE-2014-4715"),
    ("lz4", "1.9.1", "has version 1.9.4 in this folder"), ("oldlz4", "1", "has no version for this folder"),
    ("absent", "1", "has no library in this folder")])
def test_an_open_question_is_never_none_found(advisories: LibraryAdvisories, name: str, version: str, why: str) -> None:
    answer = advisories.about(bundled(name, version))
    assert answer.state is LookupState.UNKNOWN and why in answer.detail


def test_a_name_alone_matches_nothing(advisories: LibraryAdvisories) -> None:
    linked = LibraryCopy(file="/usr/lib/libbz2.so", package=Package("bzip2", "1.0.6", "pkg:deb/ubuntu/bzip2@1.0.6"))
    answer = advisories.about(linked)
    assert answer.state is LookupState.UNKNOWN
    assert answer.detail == "Not looked up: the analysed build links the system's copy."
    exact = replace(linked, package=Package("bzip2", "1.0.6", "pkg:generic/bzip2@1.0.6"))
    assert advisories.about(exact).state is LookupState.KNOWN
    elsewhere = LibraryCopy(bundled=replace(PNG, name="bzip2", version="1.0.6", path="src/bzip2"))
    assert advisories.about(elsewhere).state is LookupState.UNKNOWN


@pytest.mark.parametrize("document", [None, {"coverage_disposition": "CONFIGURED_DISABLED", "components": []}],
                         ids=["missing", "disabled"])
def test_without_a_lookup_nothing_was_looked_up(document: Mapping[str, Any] | None) -> None:
    answer = LibraryAdvisories({"dependencies": list(ROWS)}, document).about(bundled("bzip2", "1.0.6"))
    assert answer.state is LookupState.UNKNOWN and answer.short == "not looked up"


def test_the_page_names_each_library_with_its_answer() -> None:
    run = full_run()
    found = LeanDecisions.of(run.saved, run.bundles)
    row = dependency("png", "1.6.2", PNG.path)
    match = {"cve_id": "CVE-2030-0001", "confidence": "canonical_vendor", "purl": row["purl"],
             "dependency_ids": [row["dependency_id"]]}
    component = {"name": "png", "version": "1.6.2", "purl": row["purl"], "dependency_ids": [row["dependency_id"]],
                 "row_count": 1, "rows_rejected": 0, "rows_truncated": False, "unknown_advisories": [],
                 "status": "matched"}
    text = render_markdown(decision_page(found, Places(None, {}), LibraryAdvisories(
        {"dependencies": [row]}, {"components": [component], "matches": [match], "gaps": []})))
    assert "[png 1.6.2](#lib-" in text and "1 assumption, known vulnerabilities: 1." in text
    part = text.split("## Libraries and third-party code (3)")[1].split("\n## ")[0]
    lines = {name: next(line for line in part.splitlines() if name in line and line.startswith("|"))
             for name in ("png 1.6.2", "zlib1g 1:1.3", "Unknown library")}
    assert "1 known: CVE-2030-0001." in lines["png 1.6.2"]
    assert "the analysed build links the system" in lines["zlib1g 1:1.3"]
    assert "the records do not name the library" in lines["Unknown library"]
    assert not any("none found" in line for line in lines.values())
