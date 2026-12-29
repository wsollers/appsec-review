"""Lines that a build does not compile: named per build, and a function in no reviewed build is not asked about."""
from hashlib import sha256
import json

import pytest

from appsec_review.owasp_workbench.compiled_branches import load
from appsec_review.owasp_workbench.evidence import _left_out
from appsec_review.owasp_workbench.macros import Macros
from appsec_review.owasp_workbench.not_asked import set_aside

from .test_preprocessor import LINUX, build

HASH = "a" * 64


def ranges(build, *left_out, **changes):
    return {"schema": "appsec-review/compiled-branches/1", "path": "app/report.cpp", "build": build,
            "source_sha256": HASH, "source_matches": True, "compiled": 1, "reasons": [], "branches": [],
            "not_compiled": [{"first": first, "last": last, "directive": directive} for first, last, directive in left_out],
            **changes}


def written(folder, *rows):
    data = "".join(json.dumps(row) + "\n" for row in rows).encode()
    (folder / "lines.jsonl").write_bytes(data)
    return load(folder, "lines.jsonl", sha256(data).hexdigest())


def asked(first=10, last=20, **changes):
    return {"evidence_id": "e1", "source_subject": {"language": "c-cpp", "kind": "function", "name": "report",
                                                    "complete": True, **changes},
            "reference": {"locator": {"path": "app/report.cpp", "file_sha256": HASH, "lines": [first, last]}}}


WHOLE = (5, 25, 4)
# What the producer writes for a file that the build's database lacks: there is no source to compare with.
ABSENT = ranges("server", source_sha256=None, source_matches=None, compiled=None, not_compiled=None,
                reasons=["not_in_database"], contradicted=[])


def test_a_function_that_every_build_leaves_out_is_not_asked_and_stays_unresolved(tmp_path):
    # Both ends count: a function that fills the range exactly is left out.
    entry, everywhere = written(tmp_path, ranges("client", WHOLE), ranges("server", (10, 20, 9))).of(
        asked(), ["client", "server"])
    assert everywhere == {"client": 4, "server": 9}
    package = {"control": {"id": "V16.2.1"}, "evidence_references": [asked()],
               "proof_obligations": [{"supported": True, "evidence_ids": ["e1"]},
                                     {"supported": True, "evidence_ids": ["e1", "e2"]}]}
    assert set_aside([package], {}, {"e1": everywhere}) == {"not_compiled": {"V16.2.1": 1}}
    marked, partly = package["proof_obligations"]
    assert not marked["supported"] and marked["not_asked"] == {
        "why": "not_compiled", "conditions": ["client: line 4", "server: line 9"]}
    assert partly["supported"]


@pytest.mark.parametrize("server, reviewed, unrecorded, changes", [
    (ranges("server"), ["client", "server"], 0, {}),
    (ranges("server", (5, 19, 4)), ["client", "server"], 0, {}),
    (ranges("server", WHOLE, reasons=["errors_in_unit"]), ["client", "server"], 0, {}),
    (ranges("server", WHOLE, source_matches=False), ["client", "server"], 0, {}),
    (ranges("server", WHOLE, source_sha256="b" * 64), ["client", "server"], 0, {}),
    (ranges("server", not_compiled=None, reasons=["header"]), ["client"], 0, {}),
    (ABSENT, ["client", "server"], 0, {}),
    (None, ["client", "server"], 0, {}),
    (None, ["client"], 1, {}),
    (ranges("server", WHOLE), ["client", "server", "tools"], 0, {}),
    (None, ["client"], 0, {"complete": False}),
], ids=["compiled there", "last line compiled", "errors", "other source", "other hash", "header", "not in the database",
        "no record", "build without records", "a third build", "function cut off"])
def test_one_build_that_may_contain_the_function_keeps_the_question(tmp_path, server, reviewed, unrecorded, changes):
    found = written(tmp_path, ranges("client", WHOLE), *([server] if server else []))
    entry, everywhere = found.of(asked(**changes), reviewed, unrecorded=unrecorded)
    assert not everywhere
    assert any("client" in item["builds"] and item["lines"] == [10, 20] for item in entry["not_compiled"])


def test_the_left_out_lines_of_a_function_are_named_per_build(tmp_path):
    found = written(tmp_path, ranges("client", (1, 3, 1), (12, 14, 11), (18, 30, 17)),
                    ranges("server", (12, 14, 11), reasons=["included_source_not_reviewed"]))
    entry, everywhere = found.of(asked(), ["client", "server"])
    assert not everywhere and entry["kind"] == "left_out_lines" and entry["not_compiled"] == [
        {"builds": ["client", "server"], "lines": [12, 14], "directive": 11},
        {"builds": ["client"], "lines": [18, 20], "directive": 17}]
    assert found.of(asked(4, 9), ["client", "server"]) == (None, {})


@pytest.mark.parametrize("rows", [
    [ranges("client", WHOLE, schema="appsec-review/compiled-branches/2")],
    [ranges("client"), ranges("client")],
    [ranges("client", (9, 5, 4))],
    [ranges("client", reasons="none")],
    [{"path": "app/report.cpp"}],
    [["client"]],
], ids=["version", "twice", "backwards", "reasons", "fields", "no object"])
def test_a_line_that_is_no_such_record_stops_the_job(tmp_path, rows):
    with pytest.raises(ValueError, match=r"compiled_branches: line \d of lines.jsonl is no record"):
        written(tmp_path, *rows)


@pytest.mark.parametrize("missing", ["client", "server"])
def test_a_reviewed_build_that_did_not_read_the_file_needs_its_own_record(tmp_path, missing):
    present, = {"client", "server"} - {missing}
    macros = Macros({present: build(tmp_path / present, LINUX, {"app/report.cpp": "\n" * 30}),
                     missing: build(tmp_path / missing, LINUX, {"app/other.cpp": "int a;\n"})})
    record = asked()
    alone = written(tmp_path, ranges(present, WHOLE))
    assert set(_left_out(alone, macros, [record])) == {"left_out_lines"}
    both = written(tmp_path, ranges(present, WHOLE), ranges(missing, WHOLE))
    assert _left_out(both, macros, [record])["not_compiled"] == {"e1": {present: 4, missing: 4}}
