"""Every input format becomes the same claims, with nothing dropped silently."""
from __future__ import annotations

from hashlib import sha256
import json
from pathlib import Path
from typing import Any

import pytest

from appsec_review.lean.determination import vocabulary as V
from appsec_review.lean.determination.identity import SnapshotRef, lines_sha256
from appsec_review.lean.determination.intake import (
    SourceClaims,
    SourceTree,
    combine,
    read_sarif,
    read_vulnerability_list,
)

from .examples import closed

SOURCE = b"int a;\r\n\r\n  if (n) {\t\r\n    copy(n);\n}\n"
COMMIT, OTHER_COMMIT = "a" * 40, "b" * 40
SNAPSHOT = SnapshotRef("demo", "r1", None, None, COMMIT)


@pytest.fixture
def tree(tmp_path: Path) -> SourceTree:
    root = tmp_path / "target"
    (root / "src").mkdir(parents=True)
    (root / "src/a b.cpp").write_bytes(SOURCE)
    (root / "src/packet.cpp").write_bytes(SOURCE)
    (tmp_path / "secret.cpp").write_bytes(SOURCE)
    return SourceTree(root)


def digest(text: str) -> str:
    return sha256(text.encode()).hexdigest()


def alert(**changes: Any) -> dict[str, Any]:
    row = {"ruleId": "cpp/overflow-buffer", "message": {"text": "This read may be past the end."},
           "locations": [{"physicalLocation": {
               "artifactLocation": {"uri": "src/packet.cpp", "uriBaseId": "%SRCROOT%"},
               "region": {"startLine": 4, "startColumn": 5}}}],
           "partialFingerprints": {"primaryLocationLineHash": "abc:1"}}
    row.update(changes)
    return {key: value for key, value in row.items() if value is not None}


def at(uri: str, line: int | None = 4, **artifact: Any) -> list[dict[str, Any]]:
    return [{"physicalLocation": {"artifactLocation": {"uri": uri, **artifact},
                                  **({"region": {"startLine": line}} if line else {})}}]


def sarif(*results: dict[str, Any], **run: Any) -> bytes:
    rule = {"id": "cpp/overflow-buffer", "shortDescription": {"text": "Buffer overflow"},
            "defaultConfiguration": {"level": "error"}, "properties": {"tags": ["security", "external/cwe/cwe-126"]}}
    many = {"id": "cpp/many", "properties": {"tags": ["external/cwe/cwe-126", "external/cwe/cwe-787"]}}
    return json.dumps({"version": "2.1.0", "runs": [{
        "tool": {"driver": {"name": "CodeQL", "semanticVersion": "2.23.0", "rules": []},
                 "extensions": [{"name": "codeql/cpp-queries", "semanticVersion": "1.4.0", "rules": [rule, many]}]},
        "automationDetails": {"id": "/language:cpp/"}, "results": list(results), **run}]}).encode()


def read(content: bytes, **options: Any) -> SourceClaims:
    found = read_sarif(content, source_id="scan", target="demo", **{"snapshot": SNAPSHOT, **options})
    closed(combine("set", "demo", [found]))
    return found


@pytest.mark.parametrize(("lines", "text"), [
    ((1, 1), "int a;"), ((3, 3), "if (n) {"), ((1, 4), "int a;\n\nif (n) {\ncopy(n);"), ((5, 5), "}"),
])
def test_a_line_digest_strips_each_line_and_joins_with_lf(lines: tuple[int, int], text: str) -> None:
    assert lines_sha256(SOURCE, *lines) == digest(text)


@pytest.mark.parametrize("lines", [(0, 1), (4, 3), (5, 6)])
def test_lines_the_file_does_not_have_get_no_digest(lines: tuple[int, int]) -> None:
    assert lines_sha256(SOURCE, *lines) is None


def listed(source_kind: str = "vulnerability_list", *findings: dict[str, Any]) -> bytes:
    return json.dumps({
        "schema": "appsec-review/lean-vulnerability-list/1", "list_id": "mine", "source_kind": source_kind,
        "target": "demo", "snapshots": [{"target": "demo", "snapshot_id": "r1", "git_sha": COMMIT},
                                        {"target": "demo", "snapshot_id": "opaque", "content_algorithm": "tree",
                                         "content_sha256": digest("tree")}],
        "findings": list(findings)}).encode()


def test_a_list_may_mix_snapshots_and_each_finding_is_checked_against_its_own(tree: SourceTree) -> None:
    place = {"path": "src/packet.cpp", "start_line": 4, "end_line": 4}
    content = listed("vulnerability_list",
                     {"finding_id": "F-1", "snapshot_id": "r1", "title": "Overread", "statement": "It overreads.",
                      "cwe": "CWE-125", "locations": [place]},
                     {"finding_id": "F-2", "snapshot_id": "r1", "title": "Moved", "statement": "It overreads.",
                      "locations": [{**place, "line_sha256": digest("other text")}]},
                     {"finding_id": "F-3", "snapshot_id": "opaque", "title": "Elsewhere", "locations": [place]})
    found = read_vulnerability_list(content, {"r1": tree})
    closed(combine("set", "demo", [found]))
    first, moved, elsewhere = found.claims
    assert found.source.sha256 == sha256(content).hexdigest() and found.source.records == 3
    assert first.locations[0].line_sha256 == digest("copy(n);")
    assert first.hint is not None and V.ClaimGap.LOCATION_NOT_IN_SNAPSHOT not in first.gaps
    assert V.ClaimGap.LOCATION_NOT_IN_SNAPSHOT in moved.gaps
    assert elsewhere.snapshot.snapshot_id == "opaque" and elsewhere.locations[0].line_sha256 is None
    assert V.ClaimGap.NO_STATEMENT in elsewhere.gaps


def test_source_for_a_snapshot_the_list_does_not_name_is_refused(tree: SourceTree) -> None:
    with pytest.raises(ValueError, match="does not name"):
        read_vulnerability_list(listed(), {"r2": tree})


def test_a_history_lead_keeps_its_commits_and_is_not_given_a_failure() -> None:
    lead = {"finding_id": "H-1", "snapshot_id": "r1", "title": "Changed length check", "locations": [],
            "history": {"commits": [OTHER_COMMIT], "signal": "The check was removed and restored."}}
    row, = read_vulnerability_list(listed("history", lead)).claims
    assert row.source_kind is V.ClaimSourceKind.HISTORY and row.statement is None
    assert row.history is not None and row.history.commits == (OTHER_COMMIT,)
    assert V.ClaimGap.NO_STATEMENT in row.gaps


def test_the_source_tree_does_not_read_outside_its_root(tree: SourceTree) -> None:
    assert tree.content("../secret.cpp") is None
    assert tree.content("src/packet.cpp") == SOURCE


def test_a_code_scanning_alert_can_be_traced_back(tree: SourceTree) -> None:
    steps = [{"location": {"physicalLocation": at("src/packet.cpp", 1)[0]["physicalLocation"],
                           "message": {"text": "n"}}},
             {"location": {"physicalLocation": at("file:///usr/include/string.h", 9)[0]["physicalLocation"]}}]
    row, = read(sarif(alert(codeFlows=[{"threadFlows": [{"locations": steps}]}],
                            properties={"github/alertUrl": "https://api.github.com/alerts/7"})),
                query_suite="default", tree=tree).claims
    assert row.source_finding_id == "runs[0].results[0]" and row.snapshot == SNAPSHOT
    assert (row.title, row.cwe) == ("Buffer overflow", "CWE-126")
    assert row.locations[0].line_sha256 == digest("copy(n);")
    found = row.alert
    assert found is not None
    assert (found.tool, found.tool_version, found.query_suite) == ("CodeQL", "2.23.0", "default")
    assert (found.rule_id, found.level, found.category) == ("cpp/overflow-buffer", "error", "/language:cpp/")
    assert [(pack.name, pack.value) for pack in found.query_packs] == [("codeql/cpp-queries", "1.4.0")]
    assert [(mark.name, mark.value) for mark in found.fingerprints] == [("primaryLocationLineHash", "abc:1")]
    assert found.alert_url == "https://api.github.com/alerts/7" and not found.suppressed
    inside, outside = found.data_flows[0]
    assert inside.location is not None and inside.location.start_line == 1 and inside.message == "n"
    assert outside.location is None and "file:///usr/include/string.h" in (outside.message or "")


def test_an_alert_keeps_its_id_when_only_its_line_number_moves() -> None:
    before, = read(sarif(alert())).claims
    after, = read(sarif(alert(locations=at("src/packet.cpp", 40)))).claims
    changed, = read(sarif(alert(partialFingerprints={"primaryLocationLineHash": "def:1"}))).claims
    assert before.claim_id == after.claim_id != changed.claim_id


def test_alerts_with_the_same_fingerprint_stay_separate_claims() -> None:
    first, second = read(sarif(alert(), alert())).claims
    assert second.claim_id == f"{first.claim_id}-2"


def test_a_rule_without_a_template_is_kept_and_marked() -> None:
    row, = read(sarif(alert(ruleId="cpp/many"))).claims
    assert row.alert is not None and row.alert.rule_id == "cpp/many"
    assert row.hint is None and row.cwe is None and V.ClaimGap.RULE_NOT_MAPPED in row.gaps


@pytest.mark.parametrize(("reference", "artifact"), [
    ({"rule": {"index": 0, "toolComponent": {"index": 0}}}, {"uri": "src/packet.cpp"}),
    ({"rule": {"id": "cpp/overflow-buffer"}}, {"index": 0}),
])
def test_rules_and_files_may_be_given_by_index(reference: dict[str, Any], artifact: dict[str, Any]) -> None:
    row, = read(sarif(alert(ruleId=None, locations=[{"physicalLocation": {"artifactLocation": artifact}}],
                            **reference), artifacts=[{"location": {"uri": "src/packet.cpp"}}])).claims
    assert row.alert is not None and row.alert.rule_id == "cpp/overflow-buffer"
    assert row.locations[0].path == "src/packet.cpp"


@pytest.mark.parametrize(("uri", "base"), [
    ("src/a%20b.cpp", "%SRCROOT%"), ("a%20b.cpp", "SRC"), ("file:///build/src/a%20b.cpp", None), ("./src/a%20b.cpp", None),
])
def test_alert_paths_are_made_relative_to_the_target(uri: str, base: str | None, tree: SourceTree) -> None:
    bases = {"%SRCROOT%": {"uri": "file:///build/"}, "SRC": {"uri": "src/", "uriBaseId": "%SRCROOT%"}}
    row, = read(sarif(alert(locations=at(uri, **({"uriBaseId": base} if base else {}))),
                      originalUriBaseIds=bases), tree=tree).claims
    assert row.locations[0].path == "src/a b.cpp" and V.ClaimGap.LOCATION_NOT_IN_SNAPSHOT not in row.gaps


def test_records_that_are_not_claims_are_listed_with_a_reason() -> None:
    found = read(sarif(alert(), alert(kind="pass"), alert(baselineState="absent"), alert(ruleId=None),
                       alert(locations=at("../other/x.cpp")), alert(locations=at("src/packet.cpp", -3))))
    assert found.source.records == 6 and len(found.claims) == 1
    assert [(row.source_finding_id[-2:-1], row.reason) for row in found.excluded] == [
        ("1", V.ExclusionReason.NOT_A_FINDING), ("2", V.ExclusionReason.ABSENT_IN_BASELINE),
        ("3", V.ExclusionReason.UNREADABLE), ("4", V.ExclusionReason.UNREADABLE),
        ("5", V.ExclusionReason.UNREADABLE)]
    assert "../other/x.cpp" in (found.excluded[3].detail or "")


@pytest.mark.parametrize(("suppressions", "expected"), [
    ([{"kind": "external"}], True), ([{"kind": "external", "status": "underReview"}], False), ([], False)])
def test_an_accepted_suppression_is_recorded_and_the_alert_is_kept(suppressions: list, expected: bool) -> None:
    row, = read(sarif(alert(suppressions=suppressions))).claims
    assert row.alert is not None and row.alert.suppressed is expected


@pytest.mark.parametrize("results", [None, {}])
def test_a_scan_that_did_not_finish_is_not_a_clean_scan(results: Any) -> None:
    with pytest.raises(ValueError, match="did not finish"):
        read(sarif(results=results))


def test_the_scanned_commit_must_be_the_snapshot() -> None:
    provenance = [{"repositoryUri": "https://example.test/demo", "revisionId": OTHER_COMMIT}]
    with pytest.raises(ValueError, match="scanned"):
        read(sarif(alert(), versionControlProvenance=provenance))
    row, = read(sarif(alert(), versionControlProvenance=provenance), snapshot=None).claims
    assert row.snapshot is not None and row.snapshot.git_sha == OTHER_COMMIT
    unknown, = read(sarif(alert()), snapshot=None).claims
    assert unknown.snapshot is None and V.ClaimGap.NO_SNAPSHOT in unknown.gaps


def test_two_sources_may_not_use_the_same_claim_id() -> None:
    finding = {"finding_id": "F-1", "snapshot_id": "r1", "title": "Overread", "locations": []}
    one = read_vulnerability_list(listed("vulnerability_list", finding))
    two = read_vulnerability_list(listed("vulnerability_list", finding).replace(b'"mine"', b'"theirs"'))
    with pytest.raises(ValueError):
        combine("set", "demo", [one, two])
