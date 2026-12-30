"""What the linked binaries of a build may add to a store, on a small program that every test loads anew."""
from __future__ import annotations

import json
from pathlib import Path
import random
import sqlite3

import pytest

from appsec_review.reachability import evidence, Program, StoreError, query, query_pairs
from appsec_review.reachability.__main__ import main
from appsec_review.reachability.evidence import SCHEMA
from appsec_review.reachability.export import load_export
from appsec_review.reachability.sweep import Judgments

ONE, TWO, THREE = "1" * 64, "2" * 64, "3" * 64
FILE = "src/a.cpp"
UNNAMED = "caller_not_named_in_binary"
OF_TYPE = "every address-taken function of this type in this binary"
DOC = Path(__file__).parents[2] / "docs" / "architecture" / "reachability-core.md"


def key(name):
    return f"k2|{FILE}:1:1:{name}()"


def row(caller, callee, kind="direct", line=5, text="", arguments=0):
    return [key(caller), callee and key(callee), kind, FILE, line, text, arguments]


def pointer(caller, line, text="hook", kind="unresolved_pointer"):
    return row(caller, "", kind, line, text)


# ``recv`` gets the input. ``first`` and ``second`` are only ever named in the table that ``setup`` fills.
CALLS = [row("main", "setup"), row("main", "recv"), row("recv", "parse"), pointer("parse", 7), pointer("setup", 7),
         row("setup", "first", "address_taken", 3), row("setup", "second", "address_taken", 4), row("main", "idle", line=9)]
KNOWN = [call for call in CALLS if call[2] != "unresolved_pointer"]     # without an open call
NAMES = ("main", "setup", "recv", "parse", "first", "second", "idle", "lonely", "helper")


@pytest.fixture
def program(tmp_path):
    return Case(tmp_path)


class Case:
    def __init__(self, folder):
        self.folder, self.stores = folder, 0
        self.manifest = {"schema": "x", "key_version": "k2", "database_sha256": "d" * 64, "complete": True,
                         "finished": ["inputs", "input_returned", "input_parameters", "pointer_targets"]}

    def export(self, calls=(), gaps=("lonely",), names=NAMES, base=CALLS, virtual=None):
        folder = self.folder / "export"
        folder.mkdir(exist_ok=True)
        tables = {
            "functions": [[key(name), name, FILE, 1000 + at, 1000 + at, True, (virtual or {}).get(name, False), 0, False, name, False]
                          for at, name in enumerate(names)],
            "calls": [*base, *calls], "roots": [[key("main"), "main", FILE, 1]],
            "gaps": [["callers_not_recorded", FILE, "why", "", key(name), 0] for name in gaps],
            "inputs": [[key("recv"), "network", "recv", 1, FILE, 2]], "input_returned": [], "input_parameters": []}
        for name, rows in tables.items():
            (folder / f"{name}.jsonl").write_text("".join(json.dumps(item) + "\n" for item in rows), encoding="utf-8")
        (folder / "manifest.json").write_text(json.dumps(self.manifest), encoding="utf-8")
        return folder

    def load(self, *files, binaries=(ONE,), export=None, **options):
        """Load the export with these evidence files and return what the store says about them."""
        export = export or self.export(**options)
        self.stores += 1
        self.store = self.folder / f"store{self.stores}"
        paths = [item if hasattr(item, "open") else self.write(item) for item in files]
        load_export(export, self.store, build="b", evidence=paths, binaries=binaries)
        with Program(self.store) as program:
            program.verify()
            self.sha256 = program.sha256
            return program.meta.get("evidence")

    def write(self, item, name=None):
        sha, rows, header = item if len(item) == 3 else (*item, {})
        path = self.folder / (name or f"{sha[:4]}.jsonl")
        head = {"schema": SCHEMA, "build": "b", "key_version": "k2", "database_sha256": "d" * 64, "tool": "reader",
                "tool_version": "4", "binary": f"bin/{sha[0]}", "binary_sha256": sha, "symbols_sha256": None, "open_calls_listed": True, **header}
        rows = [head, *rows, {"kind": "end", "rows": len(rows)}]
        path.write_text("".join(json.dumps(item) + "\n" for item in rows if item is not None), encoding="utf-8")
        return path

    def ask(self, *names, judgments=None):
        output = self.folder / "answers"
        query([self.store], [{"item": name, "function": key(name)} for name in names], output,
              judgments=judgments)
        return {answer["item"]: answer for answer in map(json.loads, output.read_text().splitlines())}

    def results(self, *names):
        return [self.ask(name)[name]["result"] for name in names]

    def unnamed(self):
        """What the gap for callers without a name says, by function."""
        with Program(self.store) as program:
            rows = program.store.execute("SELECT f.name,g.detail FROM gaps g JOIN functions f ON f.id=g.function WHERE g.kind=?",
                                         (UNNAMED,)).fetchall()
        assert len(dict(rows)) == len(rows)
        return dict(rows)

    def pair(self, source, target):
        output = self.folder / "pairs"
        query_pairs([self.store], [{"item": 1, "from": {"function": key(source)}, "to": {"function": key(target)}}], output)
        return json.loads(output.read_text())

    def tables(self):
        with Program(self.store) as program:
            return {table: program.store.execute(f"SELECT * FROM {table}").fetchall()
                    for table in ("calls", "unresolved", "gaps", "set_calls", "closed_calls", "lifted_gaps")}


def call_targets(caller, targets, *, line=7, complete=True, certainty="proven", basis="data flow", **changes):
    listed = {"target_set": targets} if isinstance(targets, (int, str)) else {"targets": [key(name) for name in targets]}
    return {"kind": "call_targets", "caller": key(caller), "path": FILE, "line": line, **listed, "complete": complete,
            "certainty": certainty, "basis": basis, **changes}


def candidates(caller, targets, **changes):
    return call_targets(caller, targets, certainty="candidate", basis=OF_TYPE, **changes)


def target_set(name, targets):
    return {"kind": "target_set", "set": name, "targets": [key(target) for target in targets]}


def no_other_callers(function, references=(), inlined_at=(), **changes):
    return {"kind": "no_other_callers", "function": key(function), "references": [key(name) for name in references],
            "inlined_at": None if inlined_at is None else [key(name) for name in inlined_at], "without_key": 0, "image_gaps": 0,
            "basis": "every reference in the image", **changes}


def open_call(function, calls=1):
    return {"kind": "open_call", "caller": key(function), "calls": calls, "basis": "calls in the machine code"}


def not_in_binary(function, inlined_at=None):
    return {"kind": "not_in_binary", "function": key(function), "basis": "no symbol",
            "inlined_at": None if inlined_at is None else [key(name) for name in inlined_at]}


# ---- calls through a pointer that the export doesn't have

@pytest.mark.parametrize("header", [{"open_calls_listed": False}, {}], ids=("says-no", "older"))
def test_evidence_that_may_leave_out_open_calls_rules_nothing_out(program, header):
    """A file from before ``open_call`` rows looks like one of a binary that has no such call."""
    export = program.export(gaps=(), base=KNOWN)
    program.load((ONE, []), export=export)
    assert program.results("lonely", "recv") == ["not_reachable", "reachable"]
    path = program.write((ONE, [], header))
    if not header:
        path.write_text(path.read_text(encoding="utf-8").replace(', "open_calls_listed": true', ""), encoding="utf-8")
        assert "open_calls_listed" not in path.read_text(encoding="utf-8")
    [warning] = [text for text in program.load(path, (TWO, []), binaries=(ONE, TWO), export=export)["warnings"] if "open call" in text]
    answer = program.ask("lonely", "recv")
    assert (answer["lonely"]["result"], answer["lonely"]["reasons"]) == ("unknown", ["open_calls_not_listed"])
    assert answer["recv"]["result"] == "reachable" and program.pair("helper", "second")["result"] == "unknown"
    with Program(program.store) as store:
        [detail] = [row[0] for row in store.store.execute("SELECT detail FROM gaps WHERE kind='open_calls_not_listed'")]
    assert ONE in detail and detail in warning


def test_only_evidence_can_lack_the_list_of_open_calls(program):
    program.load(binaries=(), gaps=(), base=KNOWN)
    assert program.tables()["gaps"] == [] and program.results("lonely", "recv") == ["not_reachable", "reachable"]


def test_an_open_call_of_a_binary_keeps_every_pair_of_its_caller_open(program):
    program.load((ONE, []))
    assert program.pair("helper", "second")["result"] == program.pair("idle", "second")["result"] == "not_reachable"
    found = program.load((ONE, [open_call("helper", 3)]))
    assert (found["rows_used"], found["open_calls_added"]) == ({"open_call": 1}, 3)
    assert program.pair("helper", "second")["reasons"] == program.pair("helper", "idle")["reasons"] == ["unresolved_calls"]
    assert program.pair("idle", "second")["result"] == "not_reachable"


def test_the_texts_of_open_calls_are_counted_and_limited(program, monkeypatch):
    rows = [open_call("helper", 3), {**open_call("helper", 2), "basis": "jumps"}, open_call("parse")]
    found = program.load((ONE, rows))
    assert found["open_calls_added_by_basis"] == {"calls in the machine code": 4, "jumps": 2} and found["open_calls_added"] == 6
    monkeypatch.setattr(evidence, "BASES", 1)
    with pytest.raises(ValueError, match="more than 1 different texts"):
        program.load((ONE, rows))


def test_nothing_closes_an_open_call_that_only_a_binary_has(program):
    """It has no place, so a complete list can't be that of this call."""
    rows = [open_call("helper"), call_targets("helper", ["first"], line=0), call_targets("helper", ["first"])]
    assert program.load((ONE, rows))["open_calls_closed"] == 0
    assert program.pair("helper", "second")["result"] == "unknown"


def test_an_open_call_leaves_the_calls_of_the_export_as_they_are(program):
    closing = call_targets("parse", ["first"])
    assert program.load((ONE, [closing, open_call("helper")]))["open_calls_closed"] == 1
    assert program.pair("parse", "second")["result"] == "not_reachable"
    assert program.load((ONE, [closing, open_call("parse")]))["open_calls_closed"] == 1
    assert program.pair("parse", "second")["result"] == "unknown"


def hidden(calls=1):
    """Open calls in code that no function of the export may have."""
    return {"kind": "open_calls_without_caller", "calls": calls, "basis": "jumps of a library"}


@pytest.mark.parametrize("rows", [[hidden(3)], [hidden(1), hidden(2)], [{**open_call("nobody"), "calls": 3}]],
                         ids=("one-row", "two-rows", "unknown-caller"))
def test_an_open_call_without_a_caller_in_the_export_can_reach_anything(program, rows):
    export = program.export(gaps=(), base=KNOWN)
    program.load((ONE, []), export=export)
    before = program.ask("recv")["recv"]
    assert program.results("lonely") == ["not_reachable"] and program.pair("helper", "second")["result"] == "not_reachable"
    found = program.load((ONE, rows), (TWO, []), binaries=(ONE, TWO), export=export)
    assert (found["open_calls_without_caller"], found["open_calls_added"]) == (3, 0)
    assert found["rows_ignored"] == ({"unknown_caller": 1} if "caller" in rows[0] else {})
    [warning] = [text for text in found["warnings"] if "3 calls" in text]
    answer = program.ask("lonely", "recv")
    assert (answer["lonely"]["result"], answer["lonely"]["reasons"]) == ("unknown", ["open_calls_without_caller"])
    assert answer["recv"]["result"] == before["result"] == "reachable"
    pair = program.pair("helper", "second")
    assert (pair["result"], program.pair("recv", "parse")["result"]) == ("unknown", "reachable")
    with Program(program.store) as store:
        [detail] = [row[0] for row in store.store.execute("SELECT detail FROM gaps WHERE kind='open_calls_without_caller'")]
    assert ONE in detail and detail.endswith(": 3 calls") and detail.partition(": 3")[0] in warning


@pytest.mark.parametrize("changes", [{"calls": 0}, {"calls": True}, {"calls": None}, {"basis": ""}, {"caller": "x"}])
def test_a_malformed_row_of_open_calls_without_a_caller_is_refused(program, changes):
    with pytest.raises(ValueError, match="line 2"):
        program.load((ONE, [{**hidden(), **changes}]))


@pytest.mark.parametrize("changes", [
    {"calls": 0}, {"calls": -1}, {"calls": True}, {"calls": 1.0}, {"calls": None}, {"caller": None}, {"basis": ""}, {"basis": 3}, {"line": 4}])
def test_a_malformed_open_call_is_refused(program, changes):
    with pytest.raises(ValueError, match="line 2"):
        program.load((ONE, [{**open_call("helper"), **changes}]))


# ---- a gap about the callers of a function

def test_a_gap_is_lifted_if_the_binary_has_every_reference(program):
    program.load(binaries=(), base=KNOWN)
    assert program.results("lonely") == ["unknown"]
    found = program.load((ONE, [no_other_callers("lonely")]), base=KNOWN)
    assert (found["gaps_lifted"], found["gaps_kept"]) == (1, {})
    [answer] = program.ask("lonely")["lonely"]["builds"]
    assert (answer["result"], answer["path"]) == ("not_reachable", None)
    assert answer["callers_known_from"] == [f"bin/1 sha256 {ONE} (reader 4), reference: every reference in the image"]
    assert program.results("idle") == ["unknown"]


def test_a_reference_that_the_source_lacks_becomes_a_possible_call(program):
    found = program.load((ONE, [no_other_callers("lonely", ["parse"])]))
    assert (found["gaps_lifted"], found["edges_added"]) == (1, 1)
    [answer] = program.ask("lonely")["lonely"]["builds"]
    assert (answer["result"], answer["reasons"]) == ("unknown", ["only_through_possible_calls"])
    assert (answer["path"][-1]["edge"], answer["binary_edges"]) == ("binary_call", 1)


@pytest.mark.parametrize(("changes", "reason"), [
    ({"without_key": 1}, "without_key"), ({"image_gaps": 2}, "image_gaps"), ({"references": ["nobody"]}, "unknown_reference"),
    ({"inlined_at": None}, "inlined_copies_unknown"), ({"inlined_at": ["nobody"]}, "unknown_reference")])
def test_partial_evidence_lifts_no_gap(program, changes, reason):
    found = program.load((ONE, [no_other_callers("lonely", **changes)]))
    assert (found["gaps_lifted"], found["gaps_kept"]) == (0, {reason: 1})
    assert program.results("lonely") == ["unknown"]


def test_an_inlined_copy_is_a_possible_call(program):
    assert program.load((ONE, [no_other_callers("lonely", inlined_at=["parse"])]))["gaps_lifted"] == 1
    assert program.results("lonely") == ["unknown"]


def test_every_binary_of_the_build_must_say_so(program):
    first, second = (ONE, [no_other_callers("lonely")]), (TWO, [no_other_callers("lonely")])
    for files, binaries, reason in (
            ([first], (), "binaries_not_listed"), ([first, second], (), "binaries_not_listed"),
            ([first], (ONE, TWO), "binary_without_row"), ([first, (TWO, [])], (ONE, TWO), "binary_without_row")):
        found = program.load(*files, binaries=binaries, base=KNOWN)
        assert (found["gaps_lifted"], found["gaps_kept"]) == (0, {reason: 1})
        assert program.results("lonely") == ["unknown"]
    assert [TWO in warning for warning in program.load(first, binaries=(ONE, TWO))["warnings"]] == [True]
    found = program.load(second, first, binaries=(ONE, TWO), base=KNOWN)
    assert (found["gaps_lifted"], len(program.ask("lonely")["lonely"]["builds"][0]["callers_known_from"])) == (1, 2)
    assert program.results("lonely") == ["not_reachable"]


def test_an_inlined_copy_of_a_function_without_own_code_is_a_possible_call(program):
    """Both rows can be about one function, and the copy runs wherever only one of them has it."""
    found = program.load((ONE, [not_in_binary("helper", ["parse"])]))
    assert (found["edges_added"], program.results("helper")) == (1, ["unknown"])
    [step] = program.ask("helper")["helper"]["builds"][0]["path"][-1:]
    assert (step["edge"], step["via"]) == ("binary_call", f"bin/1 sha256 {ONE} (reader 4), inlined copy: no symbol")


@pytest.mark.parametrize(("copies", "lifted"), [
    (["parse"], False), (["setup", "nobody"], False), (["setup"], True), (None, True)], ids=("other", "unknown", "same", "not-known"))
def test_two_rows_with_different_inlined_copies_keep_the_gap(program, copies, lifted):
    found = program.load((ONE, [no_other_callers("lonely", inlined_at=["setup"]), not_in_binary("lonely", copies)]))
    kept = {} if lifted else {"inlined_copies_differ": 1}
    assert (found["gaps_lifted"], found["gaps_kept"], found["disagreements"]) == (int(lifted), kept, kept)


def test_a_source_call_that_the_binary_lacks_keeps_the_gap(program):
    found = program.load((ONE, [no_other_callers("lonely")]), calls=[row("helper", "lonely")])
    assert (found["gaps_lifted"], found["disagreements"]) == (0, {"source_call_not_referenced": 1})
    found = program.load((ONE, [no_other_callers("lonely", ["helper"])]), calls=[row("helper", "lonely")])
    assert (found["gaps_lifted"], found["edges_added"], found["disagreements"]) == (1, 0, {})


# ---- callers that a binary shows without a name. The export knows no caller of ``helper`` and has no gap for it.

@pytest.mark.parametrize("binaries", [(), (ONE,)])
@pytest.mark.parametrize(("rows", "reason", "shown"), [
    ([no_other_callers("helper", without_key=1)], "without_key", 1), ([no_other_callers("helper", image_gaps=1)], "image_gaps", 0),
    ([no_other_callers("helper", ["nobody"])], "unknown_reference", 1),
    ([no_other_callers("helper", inlined_at=["nobody"])], "unknown_copy", 1),
    ([no_other_callers("helper", inlined_at=None)], "inlined_copies_unknown", 0),
    ([call_targets("nobody", ["helper"])], "unknown_caller", 1),
    ([target_set(1, ["helper", "first"]), call_targets("nobody", 1)], "unknown_caller", 1),
    ([candidates("nobody", ["helper"], complete=False)], "unknown_caller_candidate", 1),
    ([not_in_binary("helper", ["nobody"])], "unknown_copy", 1)],
    ids=("without_key", "image_gaps", "reference", "copy", "copies_not_known", "call", "call_of_a_set", "possible_call", "only_a_copy"))
def test_a_caller_without_a_name_keeps_a_function_and_what_it_calls_open(program, rows, reason, shown, binaries):
    export = program.export([row("helper", "below")], names=(*NAMES, "below"), base=KNOWN)
    program.load(binaries=(), export=export)
    assert program.results("helper", "below") == ["not_reachable", "not_reachable"]
    found = program.load((ONE, rows), export=export, binaries=binaries)
    assert [program.ask(name)[name]["builds"][0]["reasons"] for name in ("helper", "below")] == [[UNNAMED], ["caller_not_covered"]]
    assert program.results("helper", "below") == ["unknown", "unknown"]
    assert f" in build b: {shown}; bin/1 sha256 {ONE} (reader 4): " in program.unnamed()["helper"]
    assert found["functions_with_unnamed_callers"] == {reason: len(program.unnamed())}
    assert any(UNNAMED in warning for warning in found["warnings"])


def test_a_function_that_nothing_refers_to_stays_ruled_out(program):
    found = program.load((ONE, [no_other_callers("helper"), call_targets("nobody", ["first"]), not_in_binary("helper")]), base=KNOWN)
    assert (program.results("helper"), list(program.unnamed())) == (["not_reachable"], ["first"])
    assert found["functions_with_unnamed_callers"] == {"unknown_caller": 1}


@pytest.mark.parametrize("virtual", [True, None], ids=("virtual", "not_known"))
def test_a_vtable_is_no_caller_of_a_virtual_function(program, virtual):
    """The sweep keeps such a function open anyway. A caller in code still gets the gap."""
    options = {"virtual": {"helper": virtual}, "base": KNOWN}
    program.load(binaries=(), **options)
    before = program.ask("helper")["helper"]["builds"][0]
    assert (before["result"], before["reasons"]) == ("unknown", ["unresolved_calls"])
    found = program.load((ONE, [no_other_callers("helper", without_key=1)]), **options)
    after = program.ask("helper")["helper"]["builds"][0]
    assert (after["result"], after["reasons"]) == ("unknown", ["unresolved_calls"])
    assert (program.unnamed(), found["functions_with_unnamed_callers"], found["warnings"]) == ({}, {}, [])
    program.load((ONE, [no_other_callers("helper", ["nobody"], without_key=1)]), **options)
    assert program.ask("helper")["helper"]["builds"][0]["reasons"] == [UNNAMED]


def test_all_rows_and_binaries_make_one_gap_with_a_count(program):
    calls = [call_targets("nobody", ["helper"]), call_targets("no one", ["helper"], line=8), call_targets("nobody", ["helper"], line=9)]
    first = ONE, [target_set(1, ["helper"]), *calls, call_targets("nobody", 1, line=10), candidates("nobody", 1, line=11),
                  *[no_other_callers("helper", ["nobody"], without_key=2)] * 2]
    found = program.load(first, (TWO, [no_other_callers("helper", without_key=3, image_gaps=1)]), binaries=(ONE, TWO))
    assert program.unnamed() == {"helper": (
        f"references without a named caller in build b: 14; bin/1 sha256 {ONE} (reader 4): calls from functions that the export "
        "doesn't have: 4, possible calls from functions that the export doesn't have: 1, references from functions that the export "
        "doesn't have: 2, references that belong to no function with a key: 4; "
        f"bin/2 sha256 {TWO} (reader 4): references that belong to no function with a key: 3, parts of the binary that couldn't be read: 1")}
    assert set(found["functions_with_unnamed_callers"].values()) == {1}


@pytest.mark.parametrize("extra", [call_targets("nobody", ["lonely"]), candidates("nobody", ["lonely"])])
def test_a_call_from_an_unknown_caller_keeps_the_gap(program, extra):
    """The other row says that nothing calls the function, and a lifted function would lose its gaps."""
    found = program.load((ONE, [no_other_callers("lonely"), extra]), base=KNOWN)
    assert (found["gaps_lifted"], found["gaps_kept"]) == (0, {"unknown_caller": 1})
    assert program.ask("lonely")["lonely"]["builds"][0]["reasons"] == [UNNAMED, "callers_not_recorded"]


def test_a_store_whose_evidence_an_older_version_loaded_is_refused(program):
    """It may lack that gap. A store without evidence has no such row and is read as before."""
    program.load((ONE, []))
    store = sqlite3.connect(program.store)
    [evidence] = store.execute("SELECT value FROM meta WHERE key='evidence'").fetchone()
    store.execute("UPDATE meta SET value=? WHERE key='evidence'", (evidence.replace("functions_with_unnamed_callers", "callers_not_named"),))
    store.commit()
    store.close()
    with pytest.raises(StoreError, match="load the export and the evidence again"):
        Program(program.store)


# ---- what else keeps a gap

@pytest.mark.parametrize("kind", ["address_taken", "callback"])
def test_a_reference_of_the_source_that_the_binary_lacks_keeps_the_gap(program, kind):
    calls = [row("helper", "lonely", kind)]
    found = program.load((ONE, [no_other_callers("lonely")]), calls=calls)
    assert (found["gaps_lifted"], found["disagreements"]) == (0, {"source_call_not_referenced": 1})
    found = program.load((ONE, [no_other_callers("lonely", ["helper"])]), calls=calls)
    assert (found["gaps_lifted"], found["disagreements"]) == (1, {})


def test_the_target_of_a_pointer_does_not_stand_for_a_missing_reference(program):
    """``helper`` calls ``lonely`` by name and through a pointer. The binary's list of references has neither."""
    found = program.load((ONE, [no_other_callers("lonely", ["main"]), call_targets("helper", ["lonely"], line=20)]),
                         calls=[row("helper", "lonely")])
    assert (found["gaps_lifted"], found["disagreements"]) == (0, {"source_call_not_referenced": 1})


def test_a_target_of_a_call_without_any_reference_keeps_the_gap(program):
    found = program.load((ONE, [no_other_callers("lonely"), call_targets("setup", ["lonely"], complete=False)]))
    assert (found["gaps_lifted"], found["disagreements"]) == (0, {"target_without_reference": 1})


def test_a_function_listed_twice_keeps_the_gap(program):
    assert program.load((ONE, [no_other_callers("lonely")] * 2))["gaps_kept"] == {"listed_twice": 1}


def test_a_lifted_gap_leaves_the_other_functions_of_the_file_alone(program):
    export = program.export(gaps=(), base=KNOWN)
    (export / "gaps.jsonl").write_text(json.dumps(["callers_not_recorded", FILE, "error", "", "", 0]) + "\n", encoding="utf-8")
    assert program.load((ONE, [no_other_callers("lonely")]), export=export)["gaps_lifted"] == 1
    assert program.results("lonely", "helper") == ["not_reachable", "unknown"]


def test_a_lifted_function_can_still_be_the_target_of_an_open_call(program):
    """The reference may be where its address is taken, so a call through a pointer may run it."""
    program.load((ONE, [no_other_callers("lonely", ["setup"])]))
    assert program.pair("parse", "lonely")["result"] == "unknown"


# ---- open calls

def test_targets_narrow_one_call_and_not_another(program):
    program.load(binaries=())
    assert [program.pair(caller, "second")["result"] for caller in ("parse", "setup")] == ["unknown", "unknown"]
    found = program.load((ONE, [target_set("hook", ["first"]), call_targets("parse", "hook")]))
    assert (found["open_calls_closed"], found["calls_with_target_set"], found["edges_added"]) == (1, 0, 1)
    assert program.pair("parse", "second")["result"] == "not_reachable"
    assert program.pair("setup", "second")["result"] == "unknown"
    [answer] = program.pair("parse", "first")["builds"]
    assert (answer["result"], answer["binary_edges"]) == ("reachable", 1)
    assert {name: answer["path"][1][name] for name in ("edge", "certain", "via", "call_path", "call_line")} == {
        "edge": "binary_direct_call", "certain": True, "via": f"bin/1 sha256 {ONE} (reader 4), proven: data flow",
        "call_path": FILE, "call_line": 7}


@pytest.mark.parametrize("shared", [False, True])
@pytest.mark.parametrize(("certainty", "kind", "result"), [
    ("proven", "binary_direct_call", "reachable"), ("candidate", "binary_call", "unknown")])
def test_a_proven_call_is_as_certain_as_a_call_in_the_source(program, shared, certainty, kind, result):
    changes = {"line": 8, "complete": False, "certainty": certainty}
    rows = [target_set(1, ["helper", "idle"]), call_targets("parse", 1, **changes)] if shared else [
        call_targets("parse", ["helper", "idle"], **changes)]
    program.load((ONE, rows), calls=[row("parse", "helper", "possible_call", 20), row("helper", "lonely")], gaps=())
    assert program.results("helper", "idle", "lonely") == [result] * 3
    [answer] = program.pair("parse", "idle")["builds"]
    assert (answer["result"], answer["path"][1]["edge"], answer["binary_edges"]) == (result, kind, 1)


@pytest.mark.parametrize(("certainty", "result", "ruled_out"), [("proven", "reachable", False), ("candidate", "unknown", True)])
def test_a_models_no_counts_for_a_candidate_and_not_for_a_proven_call(program, certainty, result, ruled_out):
    program.load((ONE, [call_targets("parse", ["helper"], line=8, complete=False, certainty=certainty)]), gaps=())
    judged = program.ask("helper", judgments={program.sha256: Judgments(calls={(key("parse"), key("helper")): False})})["helper"]
    [found] = judged["builds"]
    assert (found["result"], "ruled_out_by_model" in found["reasons"]) == (result, ruled_out)


def test_a_proven_call_to_more_targets_than_a_row_each_is_worth_stays_possible(program):
    names = (*NAMES, *(f"many{at}" for at in range(65)))
    program.load((ONE, [target_set(1, names[-65:]), call_targets("parse", 1, line=8)]), names=names)
    [answer] = program.ask("many7")["many7"]["builds"]
    assert (answer["result"], answer["path"][-1]["edge"]) == ("unknown", "binary_call")


@pytest.mark.parametrize("shared", [False, True])
@pytest.mark.parametrize(("targets", "changes", "reason"), [
    (["first"], {"complete": False}, "not_complete"), (["first", "nobody"], {}, "unknown_target"),
    (["first"], {"certainty": "candidate"}, "candidate"),
    (["first"], {"certainty": "candidate", "basis": OF_TYPE}, "candidate"), ([], {}, "no_targets")])
def test_a_partial_list_only_adds_calls(program, shared, targets, changes, reason):
    rows = [target_set(1, targets), call_targets("parse", 1, **changes)] if shared else [call_targets("parse", targets, **changes)]
    found = program.load((ONE, rows))
    assert (found["open_calls_closed"], found["open_calls_left_open"]) == (0, {reason: 1})
    assert program.pair("parse", "second")["result"] == "unknown"
    assert program.ask("first")["first"]["builds"][0]["binary_edges"] == len(targets[:1])


def test_a_call_is_closed_only_if_every_binary_lists_its_targets(program):
    first = ONE, [call_targets("parse", ["first"])]
    for files, binaries, reason in (([first], (), "binaries_not_listed"), ([first], (ONE, TWO), "binary_without_row"),
                                    ([first, (TWO, [])], (ONE, TWO), "binary_without_row"),
                                    ([first, (TWO, [candidates("parse", ["first"])])], (ONE, TWO), "candidate")):
        assert program.load(*files, binaries=binaries)["open_calls_left_open"] == {reason: 1}
        assert program.pair("parse", "second")["result"] == "unknown"
    assert program.load(first, (TWO, [call_targets("parse", [])]), binaries=(ONE, TWO))["open_calls_closed"] == 1
    assert program.pair("parse", "second")["result"] == "not_reachable"


def test_candidates_of_every_binary_do_not_close_a_call(program):
    """A cast can give the pointer a function of another type, so a list by type is never proof."""
    program.load((ONE, [candidates("parse", ["first"])]), (TWO, [candidates("parse", ["first"])]), binaries=(ONE, TWO))
    assert [program.pair("parse", target)["result"] for target in ("first", "second")] == ["unknown", "unknown"]


def test_two_binaries_with_different_lists_leave_the_call_open_with_both(program):
    found = program.load((ONE, [call_targets("parse", ["first"])]), (TWO, [call_targets("parse", ["idle"])]), binaries=(ONE, TWO))
    assert (found["disagreements"], found["open_calls_left_open"]) == ({"complete_lists_differ": 1}, {"complete_lists_differ": 1})
    assert [program.pair("parse", name)["result"] for name in ("first", "idle", "second")] == ["reachable", "reachable", "unknown"]


@pytest.mark.parametrize("targets", [["first"], []])
def test_a_source_target_that_the_binary_lacks_leaves_the_call_open(program, targets):
    found = program.load((ONE, [call_targets("parse", targets)]), calls=[row("parse", "idle", "function_pointer", 7)])
    assert found["disagreements"] == {"source_call_not_listed": 1}
    assert found["open_calls_closed"] == 0
    assert [program.pair("parse", target)["result"] for target in ("idle", "second")] == ["unknown", "unknown"]


def test_a_source_target_that_the_binary_lists_too_is_no_objection(program):
    found = program.load((ONE, [call_targets("parse", ["first"])]), calls=[row("parse", "first", "function_pointer", 7)])
    assert (found["open_calls_closed"], found["disagreements"]) == (1, {})
    assert program.results("first") == ["reachable"]


@pytest.mark.parametrize(("calls", "reason"), [
    ([pointer("parse", 7, "other")], "several_open_calls"), ([pointer("parse", 7)], "several_open_calls"),
    ([row("parse", "idle", "virtual", 7)], "other_calls_on_the_line")])
def test_another_call_on_the_line_leaves_the_call_open(program, calls, reason):
    found = program.load((ONE, [call_targets("parse", ["first"])]), calls=calls)
    assert (found["open_calls_closed"], found["open_calls_left_open"]) == (0, {reason: 1})
    assert program.pair("parse", "second")["result"] == "unknown"


@pytest.mark.parametrize("kind", ["thread", "template"])
def test_only_pointer_and_virtual_calls_can_be_closed(program, kind):
    found = program.load((ONE, [call_targets("helper", ["first"])]), calls=[pointer("helper", 7, "second", f"unresolved_{kind}")])
    assert found["open_calls_left_open"] == {"not_a_pointer_or_virtual_call": 1}
    assert program.pair("helper", "second")["result"] == "unknown"


@pytest.mark.parametrize(("kind", "line", "added"), [
    ("direct", 8, 0), ("function_pointer", 9, 0), ("function_pointer", 8, 1), ("virtual", 9, 0), ("virtual", 8, 1),
    ("address_taken", 9, 1), ("callback", 9, 1)])
def test_a_call_of_the_binary_stays_beside_a_possible_call_in_another_place(program, kind, line, added):
    """An answer about the source's call says nothing about the other one."""
    calls = [row("parse", target, kind, line) for target in ("helper", "idle")]
    found = program.load((ONE, [candidates("parse", ["helper"], line=9)]), calls=calls)
    assert found["edges_added"] == added


@pytest.mark.parametrize(("kind", "added"), [("direct", 0), ("function_pointer", 1), ("address_taken", 1)])
def test_a_proven_call_is_dropped_only_beside_a_certain_one(program, kind, added):
    calls = [row("parse", target, kind, 9) for target in ("helper", "idle")]
    found = program.load((ONE, [call_targets("parse", ["helper"], line=9, complete=False), candidates("parse", ["helper"], line=9)]),
                         calls=calls)
    assert (found["edges_added"], program.results("helper")) == (added, ["reachable"])


@pytest.mark.parametrize(("kind", "added"), [("direct", 0), ("address_taken", 0), ("callback", 0), ("function_pointer", 1), ("virtual", 1)])
def test_a_reference_of_the_binary_is_dropped_if_the_source_explains_it(program, kind, added):
    """A call through a pointer or a vtable is no reference to the function that it runs."""
    calls = [row("parse", target, kind) for target in ("helper", "idle")]
    found = program.load((ONE, [no_other_callers("helper", ["parse"])]), calls=calls)
    assert found["edges_added"] == added


def test_a_row_about_no_open_call_only_adds_calls(program):
    found = program.load((ONE, [call_targets("parse", ["first"], line=8), call_targets("parse", ["first"], path="src/none.cpp"),
                                call_targets("nobody", ["first"])]))
    assert (found["call_rows_without_open_call"], found["rows_ignored"], found["edges_added"]) == (2, {"unknown_caller": 1}, 1)
    assert program.pair("parse", "second")["result"] == "unknown"


def test_input_may_be_handed_back_to_a_caller_from_a_binary(program):
    """It stays an assumption for a proven call too: that the call happens doesn't show that the input comes back."""
    program.load((ONE, [target_set(1, ["recv"]), candidates("setup", 1)]))
    [answer] = program.ask("setup")["setup"]["builds"]
    assert (answer["path"][-1]["edge"], answer["result"]) == ("input_returned_assumed", "unknown")
    program.load((ONE, [target_set(1, ["recv"]), call_targets("helper", 1)]), calls=[row("main", "helper", line=9)])
    [answer] = program.ask("helper")["helper"]["builds"]
    assert (answer["path"][-1]["edge"], answer["binary_edges"]) == ("input_returned_assumed", 1)
    assert answer["path"][-1]["via"].startswith("bin/1 ")


@pytest.mark.parametrize(("kind", "certainty"), [("possible_call", "candidate"), ("direct", "proven")])
def test_a_path_without_a_binary_is_preferred(program, kind, certainty):
    """Even if it is longer, among the paths that are as certain."""
    calls = [row("parse", "helper", kind, 20), row("helper", "idle", kind, 21), row("idle", "lonely", line=22)]
    program.load((ONE, [call_targets("parse", ["idle", "lonely"], complete=False, certainty=certainty)]), calls=calls)
    [answer] = program.ask("lonely")["lonely"]["builds"]
    assert ([step["name"] for step in answer["path"]], answer["binary_edges"]) == (["recv", "parse", "helper", "idle", "lonely"], 0)


# ---- rows that must not change anything, and files that are refused

def test_a_function_that_is_not_in_the_binary_changes_nothing(program):
    program.load(binaries=())
    before, answers = program.tables(), program.ask(*NAMES)
    found = program.load((ONE, [not_in_binary(name) for name in NAMES]))
    assert found["rows_used"] == {"not_in_binary": len(NAMES)}
    assert program.tables() == before
    after = program.ask(*NAMES)
    for name in NAMES:
        for answer in (answers[name], after[name]):
            del answer["builds"][0]["program_sha256"]
    assert after == answers


REFUSED = {
    "schema": ({"schema": "appsec-review/program-evidence/2"}, (), "schema is"), "build": ({"build": "other"}, (), "build is"),
    "older keys": ({"key_version": "k1"}, (), "key_version is 'k1'"), "database": ({"database_sha256": "e" * 64}, (), "database_sha256"),
    "hash": ({"symbols_sha256": "E" * 64}, (), "symbols_sha256 must be"), "header field": ({"note": 1}, (), "exactly these fields"),
    "libraries": ({"shared_libraries": "a.dll"}, (), "shared_libraries must"), "a library": ({"shared_libraries": ["bin/"]}, (), "shared_libraries must"),
    "listed": ({"open_calls_listed": 1}, (), "open_calls_listed must"),
    "unlisted binary": ({"binary_sha256": THREE}, (), "doesn't list"),
    "kind": ({}, ({"kind": "guess"},), "line 2: unknown kind"), "row field": ({}, (not_in_binary("idle") | {"note": 1},), "exactly these"),
    "no field": ({}, ({"kind": "call_targets", "caller": "x"},), "exactly these"), "no list": ({}, (call_targets("idle", []) | {
        "targets": "x"},), "must be a list"), "complete": ({}, (call_targets("idle", [], complete=1),), "true or false"),
    "certainty": ({}, (call_targets("idle", [], certainty="sure"),), "certainty"), "line": ({}, (call_targets("idle", [], line=-1),), "line must"),
    "count": ({}, (no_other_callers("idle", without_key=True),), "without_key must"), "key": ({}, (no_other_callers("idle") | {
        "references": [1]},), "line 2"), "no such set": ({}, (call_targets("idle", 4),), "wasn't defined"),
    "set again": ({}, (target_set(1, []), target_set(1, ["idle"])), "defined twice"), "basis": ({}, (call_targets("idle", [], basis=""),), "basis"),
    "end": ({}, ({"kind": "end", "rows": 0},), "after the end")}


@pytest.mark.parametrize("case", sorted(REFUSED))
def test_a_file_that_is_not_right_is_refused(program, case):
    header, rows, message = REFUSED[case]
    with pytest.raises(ValueError, match=message):
        program.load((ONE, [*rows], header))
    assert not program.store.exists()


def test_a_file_that_was_cut_off_is_refused(program):
    path = program.write((ONE, [no_other_callers("lonely"), no_other_callers("lonely", without_key=1)]))
    lines = path.read_text().splitlines(keepends=True)
    for kept in (lines[:2], [*lines[:2], lines[-1]], [*lines[:2], lines[2][:20]]):
        path.write_text("".join(kept))
        with pytest.raises(ValueError):
            program.load(path)


@pytest.mark.parametrize("line", [0, 1])
def test_a_field_that_is_there_twice_is_refused(program, line):
    path = program.write((ONE, [no_other_callers("lonely")]))
    lines = path.read_text().splitlines(keepends=True)
    lines[line] = lines[line].replace("{", '{"tool": "a", ' if line == 0 else '{"without_key": 3, ', 1)
    path.write_text("".join(lines))
    with pytest.raises(ValueError, match=f"line {line + 1}: a field is there twice"):
        program.load(path)
    assert not program.store.exists()


def test_the_list_of_binaries_must_fit(program):
    with pytest.raises(ValueError, match="needs the evidence"):
        program.load(binaries=(ONE,))
    with pytest.raises(ValueError, match="64 lower-case"):
        program.load((ONE, []), binaries=("abc",))
    with pytest.raises(ValueError, match="same binary"):
        program.load((ONE, []), program.write((ONE, []), "again"))


def test_an_export_that_does_not_say_its_key_version_takes_no_evidence(program):
    del program.manifest["schema"], program.manifest["key_version"]
    with pytest.raises(ValueError, match="doesn't say which version"):
        program.load((ONE, []))


# ---- honest but incomplete evidence never hides a function that input reaches

@pytest.mark.parametrize("seed", range(12))
def test_what_input_reaches_is_never_ruled_out(program, seed):
    """The export lacks calls and says so, unless a binary has them. The binaries know some and say what they don't know."""
    chance = random.Random(seed)
    names = ["recv", *(f"f{number}" for number in range(11)), "setup"]
    ruled_out = []
    for _ in range(8):
        built = {name: chance.choice([(0,), (1,), (0, 1), (0, 1)]) for name in names}       # the binaries with this caller
        direct = {(chance.choice(names[:-1]), chance.choice(names[1:-1])) for _ in range(7)}
        hidden = {(chance.choice(names[:-1]), chance.choice(names[1:-1])) for _ in range(2)}
        opened = {(chance.choice(names[:-1]), line): set(chance.sample(names[1:-1], chance.randint(1, 2))) for line in chance.choice([(20, 21), (20,), ()])}
        taken = set().union(*opened.values())
        seen = {name for name in sorted(taken) if chance.random() < .6}
        table = {name for name in sorted(taken - seen) if chance.random() < .3}          # its address is in data only
        references = direct | hidden | {("setup", name) for name in taken - table}
        files, told = [], set()
        for binary, sha in enumerate((ONE, TWO)):
            rows = []
            for (caller, line), targets in sorted(opened.items()):
                whole = chance.random() < .8
                listed = sorted(targets) if whole else sorted(targets)[:1]
                if chance.random() < .9:
                    rows.append(call_targets(caller, listed if binary in built[caller] else [], line=line, complete=whole))
            for name in names[1:-1]:
                callers = sorted({caller for caller, target in references if target == name and binary in built[caller]})
                keyless = chance.random() < .2
                if chance.random() < .9:
                    rows.append(no_other_callers(name, callers[keyless:], without_key=int(name in table or keyless)))
                    told.update((caller, name) for caller in callers)
            files.append((sha, rows))
        export = program.export([*(row(*edge) for edge in sorted(direct)), *(pointer(*place) for place in sorted(opened)),
                                 *(row("setup", name, "address_taken", 30) for name in sorted(seen))],
                                sorted({target for _, target in hidden - told} | taken - seen), ("main", *names), base=())
        reached, todo = {"recv"}, ["recv"]
        while todo:
            source = todo.pop()
            for target in {target for caller, target in direct | hidden if caller == source}.union(
                    *(targets for (caller, _), targets in opened.items() if caller == source)) - reached:
                reached.add(target)
                todo.append(target)
        program.load(*files, export=export, binaries=chance.choice([(ONE, TWO)] * 3 + [()]))
        found = {name for name, answer in program.ask(*names).items() if answer["result"] == "not_reachable"}
        assert not found & reached
        ruled_out += found
    assert ruled_out


# ---- the store

def test_the_order_of_files_and_rows_changes_no_answer(program):
    chooser = random.Random(5)
    rows = [call_targets("parse", ["first"]), call_targets("setup", ["second"], complete=False), no_other_callers("lonely", ["parse"]),
            no_other_callers("helper", ["setup"]), candidates("helper", ["first"], line=9), not_in_binary("idle")]
    seen = []
    for _ in range(3):
        files = [(sha, rows if sha == ONE else [call_targets("parse", ["first"]), no_other_callers("lonely")]) for sha in (ONE, TWO)]
        found = program.load(*files, binaries=(ONE, TWO))
        sha256 = program.sha256
        program.load(*files[::-1], binaries=(TWO, ONE))
        assert program.sha256 == sha256
        for binary in found["binaries"]:
            del binary["file_sha256"]
        seen.append((found, program.tables()))
        chooser.shuffle(rows)
    assert seen[0] == seen[1] == seen[2]
    assert (found["gaps_lifted"], found["open_calls_closed"]) == (1, 1)


def test_the_example_in_the_page_loads(program):
    """The export has what the example says that it adds to."""
    text = DOC.read_text(encoding="utf-8").split("```jsonl\n", 1)[1].split("```", 1)[0]
    rows = [json.loads(line) for line in text.splitlines()]
    keys = {name for item in rows for field in ("caller", "function", "targets", "references") for name in
            ([item[field]] if isinstance(item.get(field), str) else item.get(field, ()))}
    export = program.export(names=(), base=(), gaps=())
    (export / "functions.jsonl").write_text("".join(json.dumps([name, "f", FILE, 1, 1, True]) + "\n" for name in sorted(keys)))
    (export / "calls.jsonl").write_text("".join(json.dumps(
        [item["caller"], "", "unresolved_pointer", item["path"], item["line"], "p"]) + "\n" for item in rows if "path" in item))
    (export / "gaps.jsonl").write_text("".join(json.dumps(
        ["callers_not_recorded", FILE, "why", "", item["function"]]) + "\n" for item in rows if "references" in item))
    (program.folder / "page.jsonl").write_text(text)
    found = load_export(export, program.folder / "page", build="server", evidence=[program.folder / "page.jsonl"],
                        binaries=[ONE])["evidence"]
    assert (found["open_calls_closed"], found["open_calls_left_open"], found["gaps_lifted"]) == (1, {"candidate": 1, "not_complete": 1}, 1)
    assert (found["edges_added"], found["calls_with_target_set"], found["open_calls_added"], found["open_calls_without_caller"]) == (3, 1, 2, 5)
    assert ["5 calls" in warning for warning in found["warnings"]] == [True]


def test_the_command_loads_and_reports_the_evidence(program, capsys):
    path = program.write((ONE, [call_targets("parse", ["first"]), no_other_callers("lonely")]))
    store = program.folder / "s"
    assert main(["load", "--export", str(program.export()), "--build", "b", "--evidence", str(path), "--binary-of-build", ONE, "--output", str(store)]) == 0
    capsys.readouterr()
    main(["summary", "--store", str(store)])
    [found] = [printed["evidence"] for printed in json.loads(capsys.readouterr().out)]
    assert found["by_source"] == {
        f"bin/1 sha256 {ONE} (reader 4), proven: data flow": {"edges_added": 1, "open_calls_closed": 1},
        f"bin/1 sha256 {ONE} (reader 4), reference: every reference in the image": {"gaps_lifted": 1}}
    assert found["binaries"][0]["binary_sha256"] == ONE
    assert (found["binaries_of_build"], found["warnings"]) == ([ONE], [])
