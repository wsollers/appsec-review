from __future__ import annotations

import json
import sqlite3

import pytest

from appsec_review.retrieval.custody_rows import selected_custody_rows
from appsec_review.retrieval.index import _selected_custody_rows

_HASH = "a" * 64
_GENERATED = {"path": f"data/generated-evidence/sources/{_HASH}.json", "sha256": _HASH, "size_bytes": 10}
_BINARY = {"path": f"data/binary-evidence/sources/{_HASH}.json", "sha256": _HASH, "size_bytes": 10}


def _database(*locations: str) -> sqlite3.Connection:
    database = sqlite3.connect(":memory:")
    database.execute("CREATE TABLE locations (path TEXT, file_sha256 TEXT, producer_location_json TEXT NOT NULL)")
    database.executemany("INSERT INTO locations VALUES (?, ?, ?)",
                         [(f"f{number}.c", _HASH, raw) for number, raw in enumerate(locations)])
    return database


def test_filtered_rows_equal_the_full_scan() -> None:
    from appsec_review.retrieval.source_resolution import PREFIX

    generated = {**_GENERATED, "path": f"{PREFIX}{_HASH}.json"}
    escaped = json.dumps({"source_backing": generated}).replace("source_backing", "\\u0073ource_backing")
    database = _database(
        "{}", '{"source_domain":"target"}', '{"tool":"infer","line":3}', '{"source_domain": "target", "tool": "x"}',
        json.dumps({"source_backing": generated}), json.dumps({"source_domain": "binary", "source_backing": _BINARY}),
        escaped,
    )
    rows = list(selected_custody_rows(database))
    assert sorted(rows) == sorted(_selected_custody_rows(database))
    assert [row[0] for row in sorted(rows)] == ["f4.c", "f5.c", "f6.c"]


def test_an_ordinary_source_identity_is_not_parsed(monkeypatch: pytest.MonkeyPatch) -> None:
    parsed: list[str] = []
    monkeypatch.setattr("appsec_review.retrieval.custody_rows.source_native", lambda row: parsed.append(row) or {})
    assert list(selected_custody_rows(_database('{"source_identity":"x","tool":"cpg"}'))) == []
    assert parsed == []


@pytest.mark.parametrize("raw", ['{"tool":', "[]", "null", " 3", '{"source_domain":4}',
                                 '{"source_domain":"other","source_backing":{}}'])
def test_a_location_the_full_scan_refuses_is_still_refused(raw: str) -> None:
    with pytest.raises(ValueError):
        list(_selected_custody_rows(_database(raw)))
    with pytest.raises(ValueError):
        list(selected_custody_rows(_database(raw)))
