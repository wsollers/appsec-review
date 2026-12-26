"""One noisy rule must not cost a query set the findings of its other rules."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from appsec_review.codeql import load_sarif, reduce_sarif, reduction_gap, sarif_bounds


def result(rule: str, number: int, *, uri: str = "src/a.cpp", text: str = "") -> dict:
    return {"ruleId": rule, "message": {"text": f"{rule} {number} {text}"}, "locations": [{"physicalLocation": {
        "artifactLocation": {"uri": uri, "uriBaseId": "%SRCROOT%"}, "region": {"startLine": number + 1}}}]}


def write(path: Path, results: list[dict], *, indent: int | None = None, ascii_only: bool = False) -> bytes:
    data = json.dumps({"version": "2.1.0", "runs": [{
        "results": results, "tool": {"driver": {"name": "CodeQL", "rules": [{"id": "quiet"}]}},
        "originalUriBaseIds": {"%SRCROOT%": {"uri": "file:///C:/src/"}}}]},
        indent=indent, ensure_ascii=ascii_only).encode()
    path.write_bytes(data)
    return data


@pytest.fixture
def reduce(tmp_path: Path):
    source, destination = tmp_path / "native.sarif", tmp_path / "results.sarif"

    def run(results: list[dict], *, bytes_limit: int = 10 ** 6, result_limit: int = 40, exclude=None, **options):
        native = write(source, results, **options)
        record = reduce_sarif(source, destination, bytes_limit=bytes_limit, result_limit=result_limit,
                              exclude=exclude)
        assert source.read_bytes() == native
        assert record["native"] == {"sha256": hashlib.sha256(native).hexdigest(), "size_bytes": len(native),
                                    "result_count": len(results)}
        document = load_sarif(destination, bytes_limit=bytes_limit, result_limit=result_limit)
        assert document["runs"][0]["tool"]["driver"]["name"] == "CodeQL"
        kept = document["runs"][0]["results"]
        assert len(kept) == record["kept_result_count"]
        return record, kept, native

    return run


@pytest.mark.parametrize("chunk", [1, 7, 4096])
def test_quiet_rules_survive_a_noisy_one(reduce, monkeypatch, chunk: int) -> None:
    monkeypatch.setattr(sarif_bounds, "_CHUNK_BYTES", chunk)
    quiet = [result("quiet", 3, text="caf\u00e9 \u4e2d"), result("r\u00e9gle", 4)]
    noisy = [result("noisy", number) for number in range(200)]
    record, kept, native = reduce([*noisy[:100], *quiet, *noisy[100:]], indent=1)
    assert [item for item in kept if item["ruleId"] != "noisy"] == quiet
    lines = [item["locations"][0]["physicalLocation"]["region"]["startLine"] for item in kept
             if item["ruleId"] == "noisy"]
    assert lines == [1, 101]
    assert {item["rule_id"]: (item["result_count"], item["kept"], item["dropped"]) for item in record["rules"]} == {
        "noisy": (200, 2, 198), "quiet": (1, 1, 0), "r\u00e9gle": (1, 1, 0)}
    assert reduction_gap(record) == (
        f"sarif_reduced: CodeQL wrote 202 results in {len(native)} bytes, over the limits of 40 results or "
        "1000000 bytes; 198 results of the largest rules are not published (noisy 198 of 200)")


def test_byte_limit_is_shared_between_rules(reduce) -> None:
    large = [result("large", number, text="x" * 2000) for number in range(50)]
    small = [result(f"small-{number}", number) for number in range(5)]
    record, kept, _native = reduce([*large, *small], bytes_limit=60_000, result_limit=1000)
    assert [item for item in kept if item["ruleId"] != "large"] == small
    assert 0 < sum(item["ruleId"] == "large" for item in kept) < 50
    assert record["dropped_result_count"] == 55 - len(kept)


def test_excluding_other_peoples_code_can_be_enough(reduce) -> None:
    seen = []

    def exclude(artifact, uri_bases):
        seen.append(artifact["uri"])
        assert uri_bases == {"%SRCROOT%": {"uri": "file:///C:/src/"}}
        return "vendored" if artifact["uri"].startswith("libs/") else None

    ours = [result("noisy", number) for number in range(30)]
    record, kept, _native = reduce([*(result("noisy", n, uri="libs/\u00fc.h") for n in range(100)), *ours],
                                   exclude=exclude)
    assert kept == ours
    assert sorted(seen) == ["libs/\u00fc.h", "src/a.cpp"]
    assert (record["excluded_results"], record["dropped_result_count"]) == ({"vendored": 100}, 0)
    assert reduction_gap(record) is None


@pytest.mark.parametrize("ascii_only", [True, False])
def test_kept_results_keep_their_exact_bytes(reduce, tmp_path: Path, ascii_only: bool) -> None:
    items = [result("noisy", number, text="caf\u00e9") for number in range(60)]
    _record, kept, native = reduce(items, ascii_only=ascii_only)
    reduced = (tmp_path / "results.sarif").read_bytes()
    for item in kept:
        text = json.dumps(item, ensure_ascii=ascii_only).encode()
        assert text in native and text in reduced


@pytest.mark.parametrize("damage", [
    lambda data: data[:-1], lambda data: data[:len(data) // 2], lambda data: data + b"{}",
    lambda data: data.replace(b'"tool":', b'"results":')])
def test_damaged_file_is_rejected_and_leaves_no_output(tmp_path: Path, damage) -> None:
    source, destination = tmp_path / "native.sarif", tmp_path / "results.sarif"
    source.write_bytes(damage(write(source, [result("noisy", number) for number in range(60)])))
    with pytest.raises(ValueError):
        reduce_sarif(source, destination, bytes_limit=10 ** 6, result_limit=40)
    assert list(tmp_path.iterdir()) == [source]
