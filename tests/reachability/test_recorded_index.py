"""Recordings of an index. That they give the same evidence is checked for every index in ``test_binary_index.py``."""
import gzip
import json
import subprocess
import sys
from pathlib import Path

import pytest

from appsec_review.reachability import peelf_index
from appsec_review.reachability.peelf_index import Absent, Callers, Code, Result, Site, Symbol
from appsec_review.reachability.recorded_index import RecordedIndex, record

SHARED = frozenset({2, -5})


class Index:
    tool, tool_version, binary, binary_sha256, symbols_sha256 = "a-tool", "1", "app.exe", "1" * 64, None

    def __init__(self, closed=(), absent=()):
        self.symbols = [Symbol("run", "C:\\src\\m\u00e4in.cpp", 3, "?run@@", 7), Symbol("other")]
        self.code = {1: Code((0,), ("?run@@",)), 2: Code((0, 1), ()), -5: Code((), ())}
        self.closed, self.none = closed, absent

    def sites(self):
        yield Site("direct", (("a.cpp", 4), ("b.cpp", 5)), (0,), (Result(SHARED, "x", True),), True, 17)
        yield Site("indirect", (), (), (Result(SHARED, "y"), Result(frozenset(), "z")), False, 0, ())
        yield Site("indirect", (), (1,), (), False, 9, (0, 1))

    def gaps(self):
        return {"b": 2, "a": 1}

    def closed_callers(self):
        return self.closed

    def absent(self):
        return self.none


@pytest.fixture
def recording(tmp_path):
    path = tmp_path / "recording"
    record(Index(), path)
    return path


def test_a_recording_has_what_the_index_says(tmp_path):
    index, path = Index(), tmp_path / "recording"
    assert record(index, path) == {"symbols": 2, "code": 3, "target_sets": 2, "sites": 3}
    found = RecordedIndex(path)
    assert (found.tool, found.tool_version, found.binary, found.binary_sha256, found.symbols_sha256) == (
        "a-tool", "1", "app.exe", "1" * 64, None)
    assert (found.symbols, found.code) == (index.symbols, index.code)
    with pytest.raises(ValueError, match="after all calls"):
        found.gaps()
    sites = list(found.sites())
    assert sites == list(index.sites()) == list(found.sites())
    assert sites[0].results[0].targets is sites[1].results[0].targets     # each set is one object, which the converter counts on
    assert [site.around for site in sites] == [None, (), (0, 1)]
    assert list(found.gaps().items()) == [("b", 2), ("a", 1)]
    with pytest.raises(FileExistsError):
        record(index, path)


def test_the_same_index_gives_the_same_bytes(tmp_path, recording):
    record(Index(), tmp_path / "again")
    assert (tmp_path / "again").read_bytes() == recording.read_bytes()


@pytest.mark.parametrize("more", [{"closed": [Callers(1, (), None, 0, 0, "why")]}, {"absent": [Absent(0, (), None, 0, 0, "why")]}], ids=("callers", "absent"))
def test_what_a_recording_cannot_hold_is_refused(tmp_path, more):
    with pytest.raises(ValueError, match="a recording can't hold that"):
        record(Index(**more), tmp_path / "recording")
    with pytest.raises(ValueError, match="isn't whole"):
        list(RecordedIndex(tmp_path / "recording").sites())


def read(path):
    index = RecordedIndex(path)
    return list(index.sites())


def test_a_file_that_was_cut_off_is_refused_at_every_length(recording):
    whole = recording.read_bytes()
    for length in range(len(whole)):
        recording.write_bytes(whole[:length])
        with pytest.raises(ValueError):
            read(recording)


@pytest.mark.parametrize(("change", "problem"), [
    (lambda rows: rows[1:], "isn't a recording"),
    (lambda rows: [["index", {**rows[0][1], "format": "another/1"}], *rows[1:]], "isn't a recording"),
    (lambda rows: rows[:-1], "isn't whole"),
    (lambda rows: [row for row in rows if row[:2] != ["site", "direct"]], "isn't whole"),
    (lambda rows: [row for row in rows if row[0] != "code"], "isn't whole"),
    (lambda rows: [*rows, rows[-1]], "after its end"),
    (lambda rows: [*rows[:-1], ["other"], rows[-1]], "unknown kind other"),
    (lambda rows: [row for row in rows if row[0] != "set"], "damaged"),
    (lambda rows: [*rows[:-1], ["site", "direct"], rows[-1]], "not enough values"),
], ids=("no-header", "format", "no-end", "lost-call", "lost-code", "two-ends", "kind", "lost-set", "short-row"))
def test_other_content_is_refused(recording, change, problem):
    with gzip.open(recording, "rt", encoding="utf-8") as stream:
        rows = [json.loads(line) for line in stream]
    with gzip.open(recording, "wt", encoding="utf-8") as stream:
        stream.writelines(json.dumps(row) + "\n" for row in change(rows))
    with pytest.raises(ValueError, match=problem):
        read(recording)


def test_it_works_without_the_rest_of_the_application(tmp_path):
    folder = Path(peelf_index.__file__).parent
    for name in ("peelf_index.py", "recorded_index.py"):
        (tmp_path / name).write_bytes((folder / name).read_bytes())
    subprocess.run([sys.executable, "-I", "-S", "-c", f"import sys; sys.path[:0] = [{str(tmp_path)!r}]; import recorded_index, "
                    "peelf_index; assert recorded_index.Site is peelf_index.Site and 'appsec_review' not in sys.modules"], check=True)
