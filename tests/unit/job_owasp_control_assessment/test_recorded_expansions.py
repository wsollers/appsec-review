"""A compiler's record of a macro use is the only thing that settles which definition a line of a build uses."""
from __future__ import annotations

from copy import deepcopy
import hashlib
import json

import pytest

from appsec_review.owasp_workbench import macros, recorded_expansions as facts, side_context
from appsec_review.owasp_workbench.evidence import redact
from appsec_review.owasp_workbench.macros import Macros

from .test_macros import MAIN, SWITCHED, USE, Read, evidence
from .test_preprocessor import LINUX, WINDOWS, build

LOUD = ("REPORT_ERROR(...)", "ops::write(__FILE__, __LINE__, __VA_ARGS__)")
QUIET = ("REPORT_ERROR(...)", "do { (void)sizeof(note(__VA_ARGS__)); } while (0)")
FILES = {MAIN: USE, "app/report.h": SWITCHED}
HASH = "a" * 64


def used(text, line, *, path="app/report.h", nested=(), generated=None):
    head, body = text
    return {"definition": {"origin": "file" if path else "command_line", "path": path, "line": line, "head": head,
                           "body": body}, "nested": list(nested), "generated": generated}


def made(*calls, statements=1, **extra):
    return {"statements": statements, "expressions": len(calls), "calls": list(calls), "argument_calls": [],
            "never_run_calls": [], "calls_through_pointer": False, **extra}


SERVER = used(LOUD, 5, generated=made("write"))
CLIENT = used(QUIET, 3, generated=made())


def of(name, *expansions, state="expanded", **changes):
    return {"build": name, "state": state, "source_sha256": HASH, "extraction_errors": 0, "units": {"compiled": 1, "expanded": 1},
            "reasons": [], "settled": state == "expanded",
            "expansions": list(expansions), **changes}


def row(*builds, name="REPORT_ERROR", line=3, column=5, path=MAIN):
    return {"schema": facts.SCHEMA, "path": path, "line": line, "column": column, "macro": name, "builds": list(builds)}


def written(folder, *rows):
    data = "\n".join(map(json.dumps, rows)).encode() + b"\n"
    (folder / "data").mkdir(exist_ok=True)
    (folder / "data/facts.jsonl").write_bytes(data)
    return facts.load(folder, "data/facts.jsonl", hashlib.sha256(data).hexdigest())


def tabled(tmp_path, *rows, files=FILES, options=None, unrecorded=0, name="REPORT_ERROR", sha256=HASH):
    """The macro and expansion entries sent for ``run``, and the summary of the job record."""
    recorded = {label: build(tmp_path / label, host, files, options=option) for label, (host, option) in (
        options or {"client": (WINDOWS, "-DQUIET_BUILD"), "server": (LINUX, "")}).items()}
    known = Macros(recorded, paths=files, read=files.get, unrecorded=unrecorded)

    def hide(text):
        return redact(text)[0]

    record = next(item for item in evidence(MAIN, files[MAIN]) if item["source_subject"]["name"] == "run")
    record["reference"]["locator"]["file_sha256"] = sha256
    expansions = facts.Expansions(written(tmp_path, *rows), known, hide) if rows else None
    table = macros.table(known, [record], source=lambda path: Read(path, files[path]) if path in files else None,
                         hide=hide, expansions=expansions)
    return [table["entries"][key] for key in table["used"].get(record["evidence_id"], {}).get(name, ())], (
        expansions.summary() if expansions else [])


def test_each_build_gets_the_definition_its_compiler_used_and_no_possible_ones(tmp_path):
    (entry,), summary = tabled(tmp_path, row(of("client", CLIENT), of("server", SERVER)))
    assert entry == {"kind": "macro_expansion", "name": "REPORT_ERROR", "definitions": [
        {"builds": ["client"], "lines": [3], "path": "app/report.h", "line": 3, "definition": " ".join(("#define", *QUIET)),
         "calls": []},
        {"builds": ["server"], "lines": [3], "path": "app/report.h", "line": 5, "definition": " ".join(("#define", *LOUD)),
         "calls": ["write"]}]}
    assert summary == [f"recorded macro expansions, build {name}: 1 of 1 asked uses are settled"
                       for name in ("client", "server")]


@pytest.mark.parametrize(("client", "reason"), [
    (None, facts.NO_BUILD_ROW),
    (of("client", state="no_invocation", reasons=["unexplained"]), facts.NO_USE),
    (of("client", state="not_in_database"), facts.NOT_THERE),
    (of("client", state="incomplete"), facts.INCOMPLETE),
    (of("client", CLIENT, source_sha256="b" * 64), facts.STALE),
    (of("client", CLIENT, SERVER), facts.SEVERAL),
    (of("client", used(QUIET, 5)), facts.OTHER_TEXT),
    (of("client", used(LOUD, 3)), facts.OTHER_TEXT),
    (of("client", used(QUIET, 3, path=None)), facts.OTHER_TEXT),
    (of("client", used(QUIET, 3, nested=[{"macro": "note", "definition": used(("note", "x"), 9)["definition"]}])),
     facts.OTHER_TEXT),
], ids=["no-entry", "no-use", "no-file", "incomplete", "stale", "several",
        "other-line", "other-text", "not-on-command-line", "inner-text"])
def test_a_build_that_is_not_settled_is_named_and_keeps_the_possible_definitions(tmp_path, client, reason):
    entries, summary = tabled(tmp_path, row(*([client] if client else []), of("server", SERVER)))
    assert [entry["kind"] for entry in entries] == ["macro_expansion", "macro"]
    assert [item["builds"] for item in entries[0]["definitions"]] == [["server"]]
    assert entries[0]["not_established"] == [{"builds": ["client"], "lines": [3], "reason": reason}]
    assert len(entries[1]["definitions"]) == 2
    assert summary[0] == f"recorded macro expansions, build client: 0 of 1 asked uses are settled; 1: {reason}"


@pytest.mark.parametrize(("why", "said"), [
    (["argument_dropped_in_some_units", "units"], "argument dropped in some units; units"),
    ("switched off", "switched off"), (None, "no reason given"), (["password = 'hunter2abc'"], "password"),
], ids=["codes", "text", "none", "credential"])
def test_the_producer_decides_what_is_settled_and_its_reasons_are_shown(tmp_path, why, said):
    entries, summary = tabled(tmp_path, row(
        of("client", CLIENT, settled=False, not_settled_because=why), of("server", SERVER, units=None, reasons=["any"])))
    assert [entry["kind"] for entry in entries] == ["macro_expansion", "macro"]
    client, server = entries[0]["definitions"]
    assert client["limit"].startswith(facts.NOT_SETTLED) and said in client["limit"] and "hunter2" not in json.dumps(entries)
    assert "sizeof" in client["definition"] and "calls" not in client
    assert "limit" not in server and server["calls"] == ["write"]
    assert entries[0]["not_established"] == [{"builds": ["client"], "lines": [3], "reason": client["limit"]}]
    assert "client: 0 of 1 asked uses are settled" in summary[0]


INCLUDED = "included_source_not_reviewed"


@pytest.mark.parametrize(("why", "changes", "settled"), [
    ([INCLUDED], {}, True),
    ([facts.DEFINITION_LEFT_OUT], {}, True),
    ([facts.DEFINITION_LEFT_OUT, INCLUDED], {}, True),
    ([], {}, False),
    ([INCLUDED, "units"], {}, False),
    ([INCLUDED, facts.DEFINITION_LEFT_OUT, "part_of_call"], {}, False),
    ([INCLUDED, "included_source_missing"], {}, False),
    (["included_source_missing"], {}, False),
    (INCLUDED, {}, False),
    (["units"], {}, False),
    ([INCLUDED], {"state": "incomplete"}, False),
    ([INCLUDED], {"source_sha256": "b" * 64}, False),
], ids=["included", "definition", "both", "no-reason", "with-another", "both-and-another", "with-unexplained",
        "unexplained", "no-list", "another", "incomplete", "stale"])
def test_source_that_was_not_reviewed_is_accepted_only_without_another_reason(tmp_path, why, changes, settled):
    entries, summary = tabled(tmp_path, row(
        of("client", CLIENT, **{"settled": False, "not_settled_because": why, **changes}), of("server", SERVER)))
    assert [entry["kind"] for entry in entries] == (["macro_expansion"] if settled else ["macro_expansion", "macro"])
    assert ("not_established" not in entries[0]) is settled
    assert [item.get("included_files") for item in entries[0]["definitions"]] == (
        [facts.INCLUDED_FILES, None] if settled else [None] * len(entries[0]["definitions"]))
    assert summary[0].startswith("recorded macro expansions, build client: " + (
        "1 of 1 asked uses are settled (1 with files whose source was not reviewed)" if settled else "0 of 1"))
    assert summary[1] == "recorded macro expansions, build server: 1 of 1 asked uses are settled"


TRACE = {"app/trace.h": "#define TRACE(x) DROP(x)\n#define DROP __noop\n", MAIN: (
    '#include "trace.h"\nvoid run(int id) {\n    TRACE(id);\n}\n')}


@pytest.mark.parametrize(("body", "empty"), [("__noop", True), (None, False)], ids=["does-nothing", "text-not-recorded"])
def test_a_definition_in_source_that_was_left_out_is_named_and_not_shown(tmp_path, body, empty):
    recorded = {"server": build(tmp_path / "server", LINUX, TRACE)}
    known = Macros(recorded, paths=TRACE, accepted={MAIN}, read=TRACE.get)
    record = next(item for item in evidence(MAIN, TRACE[MAIN]) if item["source_subject"]["name"] == "run")
    record["reference"]["locator"]["file_sha256"] = HASH
    inner = used(("DROP", "__noop"), 2, path="app/trace.h")["definition"]
    if body is None:
        inner = {"origin": "outside_source", "path": None, "line": None, "head": None, "body": None}
    expansion = used(("TRACE(x)", "DROP(x)"), 1, path="app/trace.h", nested=[{"macro": "DROP", "definition": inner}],
                     generated=made(statements=0))
    rows = row(of("server", expansion, settled=False, not_settled_because=[facts.DEFINITION_LEFT_OUT]), name="TRACE")
    entry, settled = facts.Expansions(written(tmp_path, rows), known, str).of(record, TRACE[MAIN].split("\n", 1)[1])["TRACE"]
    item, = entry["definitions"]
    assert (item["path"], item["note"]) == ("app/trace.h", facts.LEFT_OUT) and "definition" not in item
    assert settled is empty and item.get("expands_to_no_code", False) is empty and ("limit" in item) is not empty


@pytest.mark.parametrize("trap", ["#define __noop(x) keep_event(x)\n", ""], ids=["a-macro", "built-in"])
def test_a_macro_named_like_the_built_in_that_does_nothing_is_not_taken_for_it(tmp_path, trap):
    header = f"#define REPORT_ERROR(x) DROP(x)\n#define DROP __noop\n{trap}"
    inner = [{"macro": "DROP", "definition": used(("DROP", "__noop"), 2)["definition"]}]
    expansion = used(("REPORT_ERROR(x)", "DROP(x)"), 1, nested=inner, generated=made(statements=0))
    (entry,), _ = tabled(tmp_path, row(of("server", expansion)), files={**FILES, "app/report.h": header},
                         options={"server": (LINUX, "")})
    assert entry["definitions"][0].get("expands_to_no_code", False) is not bool(trap)


def switched_off(name, directive=2, **changes):
    return of(name, state="no_invocation", settled=False, not_settled_because=["switched_off", "no_invocation"],
              units={"compiled": 1, "expanded": 0}, not_compiled=directive and {"directive": directive}, **changes)


def test_a_line_that_a_build_leaves_out_is_settled_for_that_build_only(tmp_path):
    entries, summary = tabled(tmp_path, row(switched_off("client"), of("server", SERVER)))
    assert len(entries) == 1 and "not_established" not in entries[0]
    assert entries[0]["not_compiled"] == [{"builds": ["client"], "lines": [3], "directive": 2}]
    assert [item["builds"] for item in entries[0]["definitions"]] == [["server"]]
    assert summary[0] == ("recorded macro expansions, build client: 1 of 1 asked uses are settled "
                          "(1 on lines that the build leaves out)")
    entries, _ = tabled(tmp_path / "both", row(switched_off("client"), switched_off("server", 1)))
    assert len(entries) == 1 and entries[0]["definitions"] == [] and len(entries[0]["not_compiled"]) == 2


@pytest.mark.parametrize("client", [
    switched_off("client", None), switched_off("client", source_sha256="b" * 64), {**switched_off("client"), "units": None},
    {key: value for key, value in switched_off("client").items() if key != "not_compiled"},
], ids=["no-directive", "stale", "no-units", "no-field"])
def test_without_the_positive_record_a_line_is_not_said_to_be_left_out(tmp_path, client):
    entries, _ = tabled(tmp_path, row(client, of("server", SERVER)))
    assert "not_compiled" not in entries[0] and entries[0]["not_established"][0]["builds"] == ["client"]
    assert [entry["kind"] for entry in entries] == ["macro_expansion", "macro"]


def test_a_reviewed_build_without_records_keeps_the_question_open(tmp_path):
    entries, _ = tabled(tmp_path, row(of("client", CLIENT), of("server", SERVER)), unrecorded=1)
    assert entries[0]["not_established"] == [{"reason": macros.NO_RECORDS.format(1)}] and len(entries) == 2


@pytest.mark.parametrize("rows", [
    [row(of("client", state="no_invocation"), of("server", state="no_invocation"))],
    [row(of("client", CLIENT), of("server", SERVER), line=4)],
], ids=["no-use", "no-row"])
def test_records_that_settle_nothing_leave_the_request_as_it_was(tmp_path, rows):
    entries, summary = tabled(tmp_path, *rows)
    assert entries == tabled(tmp_path / "without")[0] and "0 of 1" in summary[0]


def test_one_line_that_is_not_settled_keeps_the_possible_definitions(tmp_path):
    files = {**FILES, MAIN: USE.replace("}\n", '    REPORT_ERROR("again", id);\n}\n')}
    entries, _ = tabled(tmp_path, row(of("client", CLIENT), of("server", SERVER)), files=files)
    assert [item["lines"] for item in entries[0]["definitions"]] == [[3], [3]] and len(entries) == 2
    assert entries[0]["not_established"] == [{"builds": ["client", "server"], "lines": [4], "reason": facts.NO_ROW}]


@pytest.mark.parametrize(("body", "nested", "empty"), [
    ("", None, True), ("DROP(x)", "", True), ("write_event", None, False), ("DROP(x)", "write_event", False),
], ids=["nothing", "through-another", "a-name", "a-name-through-another"])
def test_only_a_macro_that_is_replaced_by_nothing_is_said_to_become_no_code(tmp_path, body, nested, empty):
    lines = [f"#define REPORT_ERROR(x) {body}".rstrip(), *([f"#define DROP(x) {nested}".rstrip()] if nested is not None else [])]
    inner = [] if nested is None else [{"macro": "DROP", "definition": used(("DROP(x)", nested), 2)["definition"]}]
    expansion = used(("REPORT_ERROR(x)", body), 1, nested=inner, generated=made(statements=0))
    (entry,), _ = tabled(tmp_path, row(of("server", expansion)), files={**FILES, "app/report.h": "\n".join(lines) + "\n"},
                         options={"server": (LINUX, "")})
    item, = entry["definitions"]
    assert item.get("expands_to_no_code", False) is empty and "calls" not in item
    assert [found["name"] for found in item.get("uses", ())] == (["DROP"] if nested is not None else [])


def test_a_settled_definition_can_have_code_that_is_not_known_or_a_virtual_call(tmp_path):
    virtual = used(LOUD, 5, generated=made("write", calls_virtual=["", "size", "write"], never_run_calls=["size"]))
    (entry,), _ = tabled(tmp_path, row(of("client", used(QUIET, 3)), of("server", virtual)))
    assert "not_established" not in entry and "calls" not in entry["definitions"][0]
    assert entry["definitions"][1]["calls"] == entry["definitions"][1]["calls_virtual"] == ["write"]


def test_text_comes_from_the_reviewed_source_with_credentials_hidden(tmp_path):
    text = ("API_KEY", '"hunter2abc"')
    files = {MAIN: "const char *run() {\n    return API_KEY;\n}\n"}
    options = {"server": (LINUX, "'-DAPI_KEY=\"hunter2abc\"'")}
    (entry,), _ = tabled(tmp_path, row(of("server", used(text, None, path=None)), name="API_KEY", line=2, column=12),
                         files=files, options=options, name="API_KEY")
    assert entry["definitions"][0]["path"] == macros.COMMAND_LINE and "hunter" not in json.dumps(entry)
    outside = used((None, None), None)
    outside["definition"] = {"origin": "outside_source", "path": None, "line": None, "head": None, "body": None}
    (entry,), _ = tabled(tmp_path / "o", row(of("client", outside), of("server", SERVER)))
    assert entry["definitions"][0] == {"builds": ["client"], "lines": [3], "note": macros.NOT_GIVEN["outside"]}


def test_a_settled_log_macro_leads_only_to_the_function_it_uses(tmp_path):
    files = {**FILES, "app/ops.cpp": (
        "void ops::write(const char* file, int line) {\n    record.time = clock_now();\n    store(file, line);\n}\n"
        "void note(int id) {\n    record.time = clock_now();\n}\n")}
    recorded = {"server": build(tmp_path / "server", LINUX, files, sources=(MAIN, "app/ops.cpp"))}
    known = Macros(recorded, paths=files, read=files.get)
    record, = evidence(MAIN, USE)
    record["reference"]["locator"]["file_sha256"] = HASH

    def behind(expansions):
        table = macros.table(known, [record], expansions=expansions,
                             source=lambda path: Read(path, files[path]) if path in files else None)
        return [(entry["kind"], entry["name"]) for entry in macros.of_log_lines(table, record, most=6000)]

    assert behind(facts.Expansions(written(tmp_path, row(of("server", SERVER))), known, str)) == [
        ("macro_expansion", "REPORT_ERROR"), ("macro_function", "ops::write")]
    for calls, target in ((["ops::write"], [("macro_function", "ops::write")]), (["app::ops::write<int, F<int>>"], [
            ("macro_function", "ops::write")]), (["other::write"], []), ([], [("macro_function", "ops::write")])):
        expansion = used(LOUD, 5, generated=made(*calls))
        assert behind(facts.Expansions(written(tmp_path, row(of("server", expansion))), known, str))[1:] == target
    dead = used(LOUD, 5, generated=made(never_run_calls=["ops::write"]))
    assert len(behind(facts.Expansions(written(tmp_path, row(of("server", dead))), known, str))) == 1
    assert ("macro", "REPORT_ERROR") in behind(None)


def test_the_file_is_checked_when_it_is_read(tmp_path):
    good = row(of("server", SERVER))
    assert written(tmp_path, good).of((MAIN, 3, 5, "REPORT_ERROR"))["server"]["state"] == "expanded"
    assert facts.load(tmp_path, "data/facts.jsonl", "0" * 64) is None
    with pytest.raises(ValueError, match="macro_facts: data/gone.jsonl cannot be read"):
        facts.load(tmp_path, "data/gone.jsonl", HASH)
    (tmp_path / "data/link.jsonl").symlink_to(tmp_path / "data/facts.jsonl")
    with pytest.raises(ValueError, match="cannot be read"):
        facts.load(tmp_path, "data/link.jsonl", HASH)
    wrong = [deepcopy(good) for _ in range(10)]
    wrong[0]["schema"], wrong[1]["line"], wrong[2]["builds"][0]["state"] = "appsec-review/macro-expansion/1", "3", "maybe"
    wrong[3]["builds"][0]["expansions"], wrong[4]["builds"][0]["not_settled_because"] = [], [{}]
    wrong[5]["builds"] *= 2
    del wrong[6]["builds"][0]["settled"]
    wrong[7]["builds"][0]["state"] = "no_invocation"
    wrong[8]["builds"][0]["not_settled_because"] = ["units"]
    wrong[9]["builds"][0]["not_compiled"] = {"directive": 2}
    for item in (*([value] for value in wrong), [good, good], [[]]):
        with pytest.raises(ValueError, match=r"macro_facts: line \d of data/facts.jsonl is no record"):
            written(tmp_path, *item)


def test_the_instructions_never_let_a_missing_record_read_as_nothing_logged():
    assert "It never means that the line does nothing or logs nothing" in side_context.rule([{"kind": facts.KIND}])
    assert "says nothing about what the line does" in facts.NO_USE


@pytest.mark.parametrize(("virtual", "said"), [(["write"], None), ([""], True)], ids=["named", "pointer"])
def test_a_virtual_call_that_no_other_list_has_is_not_read_as_no_call(tmp_path, virtual, said):
    (entry,), _ = tabled(tmp_path, row(of("client", used(QUIET, 3)), of("server", used(
        LOUD, 5, generated=made(calls_virtual=virtual)))))
    item = entry["definitions"][1]
    assert not {"calls", "calls_virtual"} & item.keys() and item.get("calls_through_pointer") is said
