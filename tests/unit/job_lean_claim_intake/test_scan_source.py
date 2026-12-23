"""A scan that names no commit is compared with the source under review. All scans here are made up."""
from __future__ import annotations

from collections.abc import Mapping
from hashlib import md5, sha256
from typing import Any

import pytest

from appsec_review.lean.determination.vocabulary import ClaimGap
from tests.unit.lean_determination.examples import PATH

from .review import COMMIT, READ, SERVE, SOURCE, Intake, Review, code, scan

LINE = "return read_u16(p, n);"  # line 13, after four spaces
OTHER = "return other_text(p, n);"
WIDE = 'say("\u00e4\u20ac\U0001f600"); parse(p, n);'
RIGHT, WRONG = sha256(SOURCE.encode()).hexdigest(), "0" * 64
LOST, REMARK = ClaimGap.LOCATION_NOT_IN_SNAPSHOT, ClaimGap.SOURCE_VERSION_NOT_CONFIRMED


def region(text: str | None = None, start: int = 13, **columns: int) -> dict[str, Any]:
    return {"startLine": start, **columns, **({} if text is None else {"snippet": {"text": text}})}


def at(of: Mapping[str, Any], context: Mapping[str, Any] | None = None, path: str = PATH) -> dict[str, Any]:
    return {"physicalLocation": {"artifactLocation": {"uri": path}, "region": of,
                                 **({"contextRegion": context} if context else {})}}


def alert(*places: Mapping[str, Any], hashes: Mapping[str, str] | None = None, **result: Any) -> dict[str, Any]:
    """A scan without a commit whose one alert is at these places."""
    found = scan(13, commit=None)
    found["runs"][0]["results"][0] |= {"locations": list(places), **result}
    if hashes:
        found["runs"][0]["artifacts"] = [{"location": {"uri": PATH}, "hashes": hashes}]
    return found


def read(review: Review, content: object, text: str = SOURCE, **settings: Any) -> Intake:
    return review.run(review.checkout(text), sarif=[{**review.supply("scan.sarif", content), "source_id": "codeql"}],
                      **settings)


def check(found: Intake, index: int = 0) -> Mapping[str, Any]:
    return found.document["claims"][index]["reported"]["source_check"]


@pytest.mark.parametrize(("content", "basis", "gaps"), [
    (alert(at(region(LINE))), "text", ()),
    (alert(at(region("read_u16", startColumn=12, endColumn=20))), "text", ()),
    (alert(at(region(f"    {LINE}\r\n        n++;\r\n", endLine=14))), "text", ()),
    (alert(at(region(), region(f"{{\n    {LINE}\n    n++;", 12, endLine=14))), "text", ()),
    (alert(at(region()), hashes={"sha-256": RIGHT.upper()}), "file_hash", ()),
    (alert(at(region()), hashes={"md5": md5(SOURCE.encode()).hexdigest()}), "file_hash", ()),
    (alert(at(region(LINE)), hashes={"sha-256": WRONG}), "text_in_changed_file", (REMARK,)),
    (alert(at(region())), "nothing_to_compare", (REMARK,)),
    (alert(at(region("requires login"))), "nothing_to_compare", (REMARK,)),
    (alert(at(region()), hashes={"unheard-of": WRONG}), "nothing_to_compare", (REMARK,)),
    (alert(at(region(LINE)), at(region(start=3))), "nothing_to_compare", (REMARK,)),
    (alert(at(region(OTHER))), "text", (LOST,)),
    (alert(at(region("read_u16"))), "text", (LOST,)),
    (alert(at(region(LINE), region(OTHER, 14))), "text", (LOST,)),
    (alert(at(region()), hashes={"sha-256": WRONG}), "file_hash", (LOST,)),
    (alert(at(region(LINE, 99))), "no_such_place", (LOST,)),
], ids=["line", "columns", "crlf", "context", "hash", "md5", "changed-file", "nothing", "withheld", "unknown-hash",
        "one-place-unsure", "other-line", "part-of-line", "other-context", "other-hash", "past-the-end"])
def test_a_scan_without_a_commit_is_compared_with_the_source(review: Review, content: dict[str, Any], basis: str,
                                                             gaps: tuple[ClaimGap, ...]) -> None:
    found = read(review, content)
    claim, = found.claims.claims
    differs = LOST in gaps
    assert tuple(gap for gap in claim.gaps if gap in (LOST, REMARK)) == gaps
    assert (check(found)["basis"], [row["what"] for row in check(found)["differs"]]) == (
        ("differs", [basis]) if differs else (basis, []))
    assert found.row(claim.claim_id)["compiled_in"] == ([] if differs else ["release"])
    assert [row.line_sha256 is None for row in claim.locations] == [differs] * len(claim.locations)
    assert any("line numbers were not used" in gap for gap in found.gaps) is differs
    assert any("names no commit" in gap for gap in found.gaps) is bool(gaps)
    assert LINE not in found.published and OTHER not in found.published


@pytest.mark.parametrize(("start", "end"), [(13, 24), (14, 25), (19, 30)], ids=["characters", "utf-16", "bytes"])
def test_columns_can_count_characters_units_or_bytes(review: Review, start: int, end: int) -> None:
    target = review.checkout(others={"src/wide.c": f"{WIDE}\n"})
    content = alert(at(region("parse(p, n)", 1, startColumn=start, endColumn=end), path="src/wide.c"))
    found = review.run(target, sarif=[{**review.supply("scan.sarif", content), "source_id": "codeql"}])
    assert check(found)["basis"] == "text"


def test_only_the_place_with_other_text_loses_the_text_it_was_matched_to(review: Review) -> None:
    found = read(review, alert(at(region(LINE)), at(region(OTHER, 3))))
    claim, = found.claims.claims
    assert [row.line_sha256 is None for row in claim.locations] == [False, True] and LOST in claim.gaps
    assert check(found)["differs"] == [{"path": PATH, "start_line": 3, "in_data_flow": False, "what": "text"}]


def test_the_steps_of_a_data_flow_are_compared_too(review: Review) -> None:
    def flow(*steps: Mapping[str, Any]) -> dict[str, Any]:
        content = alert(at(region(LINE)), codeFlows=[{"threadFlows": [{"locations": [
            {"index": number} for number in range(len(steps))]}]}])
        content["runs"][0]["threadFlowLocations"] = [{"location": row} for row in steps]
        return content

    header = at(region("memcpy(a, b, n);", 5), path="usr/include/string.h")
    found = read(review, flow(header, at(region(start=3)), at(region(LINE))))
    assert check(found) == {"basis": "text", "differs": []} and REMARK not in found.claims.claims[0].gaps
    found = read(review, flow(header, at(region(OTHER, 3)), at(region(LINE))))
    claim, = found.claims.claims
    assert check(found)["differs"] == [{"path": PATH, "start_line": 3, "in_data_flow": True, "what": "text"}]
    assert LOST in claim.gaps and claim.alert is not None
    assert [step.location and step.location.line_sha256 is None for step in claim.alert.data_flows[0]][1:] == [True, False]


def test_only_the_runs_that_name_no_commit_are_compared(review: Review) -> None:
    both = scan(13, commit=COMMIT)
    both["runs"][0]["results"][0]["locations"] = [at(region(OTHER))]
    both["runs"] += alert(at(region(OTHER)))["runs"] * 2
    found = read(review, both)
    assert [row["reported"]["source_check"]["basis"] for row in found.document["claims"]] == [
        "commit", "differs", "differs"]
    assert [LOST in claim.gaps for claim in found.claims.claims] == [False, True, True]
    elsewhere = read(review, scan(13, commit="d" * 40))
    assert check(elsewhere) is None and elsewhere.claims.claims[0].gaps.count(REMARK) == 0


def test_a_finding_about_other_text_does_not_continue_the_claim_at_its_line(review: Review) -> None:
    earlier, = read(review, scan(13)).claims.claims
    saved = review.decide(review.checkout(), [earlier])
    content = alert(at(region(OTHER)))
    found = read(review, content, rounds=[saved])
    assert sorted(found.origins.values()) == ["carried", "new"] and found.origins[earlier.claim_id] == "carried"
    new = next(row for row in found.claims.claims if row.claim_id != earlier.claim_id)
    assert LOST in new.gaps and LOST not in found.claim(earlier.claim_id).gaps
    assert earlier.claim_id in found.row(new.claim_id)["may_repeat"]
    # The same report again is still the same finding, and a scan of this source is a new one.
    saved = review.decide(review.checkout(), [new])
    assert set(read(review, content, rounds=[saved]).origins.values()) == {"continued"}
    assert sorted(read(review, alert(at(region(LINE))), rounds=[saved]).origins.values()) == ["carried", "new"]


def test_the_remark_stays_with_a_claim_until_a_scan_confirms_its_source(review: Review) -> None:
    unsure = alert(at(region()))
    claim, = read(review, unsure).claims.claims
    saved = review.decide(review.checkout(), [claim])

    def later(content: object, text: str) -> tuple[ClaimGap, ...]:
        return read(review, content, text, rounds=[saved]).claim(claim.claim_id).gaps

    moved = "// one line more\n" + SOURCE
    changed = READ + code("parse", "n = n + 1;", LINE) + SERVE
    assert [later(unsure, text).count(REMARK) for text in (SOURCE, moved, changed)] == [1, 1, 1]
    gone = later(unsure, READ + SERVE.replace("parse(p, n)", "read_u16(p, n)"))
    assert (gone.count(REMARK), gone.count(LOST)) == (1, 1)
    assert REMARK not in later(alert(at(region(LINE))), SOURCE) and REMARK not in later(scan(13), SOURCE)


def test_a_claim_that_was_confirmed_stays_confirmed(review: Review) -> None:
    claim, = read(review, alert(at(region(LINE)))).claims.claims
    saved = review.decide(review.checkout(), [claim])
    found = read(review, alert(at(region())), rounds=[saved])
    assert found.origins == {claim.claim_id: "continued"} and REMARK not in found.claim(claim.claim_id).gaps
    assert check(found)["basis"] == "nothing_to_compare"
