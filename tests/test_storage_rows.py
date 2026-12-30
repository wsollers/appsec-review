from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path

import pytest

from appsec_review.storage import rows
from appsec_review.storage.atomic import canonical_json, file_sha256
from appsec_review.storage.verify import ArtifactIntegrityError

ROWS = [{"b": "\u00e4\u20ac\U0001f600", "a": "]},{\\\""}, 12, "x" * 40, [], {"n": [1.5, None, True]}, 345]


@pytest.mark.parametrize("window", [1, 7, 1 << 20])
def test_a_document_around_rows_on_disk_has_the_bytes_of_the_whole_one(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, window: int
) -> None:
    monkeypatch.setattr(rows, "_WINDOW", window)
    whole = {"z": {"y": 1}, "items": ROWS, "a": "first", "none": []}
    path = tmp_path / "document.json"
    path.write_bytes(canonical_json(whole))
    read = rows.read_document(path, ("items", "none", "absent"))
    assert isinstance(read["items"], rows.DiskRows) and read == whole and read["items"][-2:] == ROWS[-2:]
    assert b"".join(rows.document_chunks(read)) == path.read_bytes()
    assert rows.document_sha256(read) == file_sha256(path)
    path.write_text(json.dumps(whole, indent=2), encoding="utf-8")     # not canonical, the same values
    assert rows.read_document(path, ("items",)) == whole
    path.write_bytes(canonical_json(whole) + b"{}")
    with pytest.raises(ValueError, match="goes on after its object"):
        rows.read_document(path, ("items",))


def test_collected_rows_are_ordered_by_key_and_a_changed_file_is_noticed(tmp_path: Path) -> None:
    spool = rows.RowSpool(tmp_path)
    for key, value in (("b", 1), ("a", 2), ("b", 0), ("a", 3)):
        spool.add(key, value)
    assert list(spool.rows()) == [2, 3, 1, 0]
    path = tmp_path / "document.json"
    path.write_bytes(canonical_json({"items": [10, 20]}))
    items = rows.read_document(path, ("items",))["items"]
    path.write_bytes(canonical_json({"items": [10, 21]}))
    assert items[0] == 10
    with pytest.raises(ArtifactIntegrityError):
        items[1]


def test_rows_are_read_where_the_system_has_no_positioned_read(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delattr(os, "pread", raising=False)                     # as on Windows
    spool = rows.RowSpool(tmp_path)
    for number in range(50):
        spool.add(f"{number:03}", {"row": number})
        assert spool.rows()[number // 2] == {"row": number // 2}       # reading doesn't move the place of the next row
    collected = spool.rows()
    path = tmp_path / "document.json"
    path.write_bytes(json.dumps({"items": ROWS}, indent=1).replace("\n", "\r\n").encode())    # Windows keeps these bytes too
    items = rows.read_document(path, ("items",))["items"]
    with ThreadPoolExecutor(8) as readers:
        assert list(readers.map(collected.__getitem__, [*range(50)] * 20)) == [{"row": number} for number in range(50)] * 20
        assert list(readers.map(items.__getitem__, [*range(len(ROWS))] * 50)) == ROWS * 50
