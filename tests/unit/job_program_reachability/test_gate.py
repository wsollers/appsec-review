"""What the gate before the paid vetting does with the store that the job made: a query without a result holds nothing back."""
from __future__ import annotations

import csv
import json
import re
import struct
from pathlib import Path
from types import SimpleNamespace

import pytest

from appsec_review.config import VettingSettings
from appsec_review.config.inference_review import ReachJudgmentSettings
from appsec_review.jobs.job_codeql_analysis import job as codeql_job
from appsec_review.jobs.job_program_reachability import container
from appsec_review.reachability.published import published_stores
from appsec_review.reachability.tables import FOLLOWED_INPUT, OTHER_INPUT
from appsec_review.review.issue_gate import IssueGate, ScoredIssue
from appsec_review.review.issue_stream import merge_records
from appsec_review.review.lead_first_check import ReachabilityMissingError
from appsec_review.review.line_owners import Node, ParsedFile
from appsec_review.review.reach_judgments import judge_reachability, load_reach_judgment_guidance
from appsec_review.runtime.artifacts import unseal_tree
from appsec_review.storage import file_sha256
from tests.reachability.test_program_export import HEADERS, MAIN, PARSE, RUN, SOURCE, call, function
from tests.test_debug_symbol_pdb import _msf
from tests.unit.job_program_reachability.support import CLIENT, JOB, ROOT, SERVER, Run
from tests.unit.review.test_issue_gate import HIGH, _no_call, outcomes
from tests.unit.review.test_reach_outside_code import PROFILE

PLACES = {"called": 3, "nobody-calls-it": 20}
COMPILED_FILES = container.Database.compiled_files
FUNCTIONS = SimpleNamespace(parsed=lambda path, *, name: ParsedFile({Node("function_definition", 1, 9, 0, 99),
                                                                     Node("function_definition", 20, 25, 100, 199)}))


@pytest.fixture(autouse=True)
def _complete_build(tmp_path: Path, monkeypatch):
    """The list of the files that the build compiled, so that only the case itself is missing."""
    monkeypatch.setattr(container.Database, "compiled_files", lambda _self: [f"/workspace/{path}" for path in SOURCE])
    yield
    unseal_tree(tmp_path)


def _never(*_args) -> None:
    raise AssertionError("the gate must not wait")


def vet(run: Run, folder: str = "vetting", *, go_on: bool = False, path: str = "src/parse.cpp") -> tuple[dict[str, str], list[str], tuple[str, ...]]:
    """The outcome of each issue, the limits that the report shows, and the gaps of the stores.

    A gap stops the review, unless it may ``go_on`` without reachability.
    """
    vetting, stores, root = VettingSettings(allow_missing_reachability=go_on), published_stores(run.root, run.metadata), run.root.parent / folder

    def judge(stores, items, output):
        summary = judge_reachability(stores, items, output, settings=ReachJudgmentSettings(enabled=True), profile=PROFILE,
                                     infer=_no_call, guidance=load_reach_judgment_guidance(ROOT), schemas=None, sources=FUNCTIONS)
        return {**summary, "items_without_a_function": 0, "outside": {}}

    root.mkdir()
    gate = IssueGate(root, vetting=vetting, stores=stores, judge=judge, pause=_never)
    records = gate.settle("hunt", "p", [ScoredIssue(name, (), name, ({"path": path, "start_line": line},), HIGH)
                                        for name, line in PLACES.items()])
    return outcomes(records), merge_records(root, root / "out", vetting=vetting)["reachability_limits"], stores.gaps


def empty(run: Run, *names: str) -> None:
    """CodeQL finishes these result sets with only the names of the columns."""
    for name in names:
        path = run.containers.folder / "results" / f"{name}.csv"
        path.write_text(path.read_text().splitlines()[0] + "\n")


def add(run: Run, name: str, *rows: list[object]) -> None:
    with (run.containers.folder / "results" / f"{name}.csv").open("a", newline="") as stream:
        csv.writer(stream, lineterminator="\n").writerows(rows)


def large(run: Run, functions: int) -> None:
    """A program with this many functions with a body, in which every query finds something."""
    keys = [f"k2|src/parse.cpp:{10 * number}:6:helper{number}()" for number in range(100, 96 + functions)]    # It has 4 already.
    add(run, "functions.functions", *map(function, keys))
    add(run, "shapes.shapes", *([key, 0, "false", ""] for key in keys))
    for name, row in {"pointer_calls": call(MAIN, RUN, "function_pointer"),
                      "input_returned": [MAIN, "return", "network", "true", "src/main.cpp", 2],
                      "input_parameters": [PARSE, 0, "network", "src/parse.cpp", 3]}.items():
        (run.containers.folder / "results" / f"{name}.{name}.csv").write_text(HEADERS[f"{name}.{name}"] + "\n")
        add(run, f"{name}.{name}", row)


def stops(run: Run, *texts: str) -> None:
    """With the default settings, the review ends before its first model call and says why."""
    with pytest.raises(ReachabilityMissingError, match="stopped before its first model call") as error:
        vet(run, "stopped")
    assert not [text for text in texts if text.removeprefix("reachability: ") not in str(error.value)], error.value


def retry_required(run: Run) -> bool:
    """``ResumePlanner`` runs a job again if this is set."""
    return json.loads((run.root / "jobs" / JOB / "default" / "current" / "status.json").read_text())["retry_required"]


def one_part_fails(run: Run) -> None:
    run.containers.too_much = lambda name, number, count: name == "input_parameters" and (count == 1 or number % 8 == 3)


CASES = {
    "inputs": lambda run: run.containers.fail("inputs"),
    "input_parameters": lambda run: run.containers.fail("input_parameters"),
    "input_returned": lambda run: run.containers.fail("input_returned"),
    "pointer_calls": lambda run: run.containers.fail("pointer_calls"),
    "shapes": lambda run: run.containers.fail("shapes"),
    "one part of input_parameters": one_part_fails,
    "calls is empty": lambda run: empty(run, "calls.calls"),
    "functions is empty": lambda run: empty(run, "functions.functions", "functions.same_function"),
    "gaps is empty": lambda run: empty(run, "gaps.gaps", "gaps.files"),
    "shapes is empty": lambda run: empty(run, "shapes.shapes"),
    "roots and inputs are empty": lambda run: empty(run, "roots.roots", "inputs.inputs"),
    "inputs is empty": lambda run: empty(run, "inputs.inputs"),
}


@pytest.mark.parametrize("case", sorted(CASES))
def test_a_store_without_all_results_stops_the_review_and_holds_nothing_back(tmp_path: Path, monkeypatch, case: str) -> None:
    run = Run(tmp_path, monkeypatch)
    CASES[case](run)
    run.go()
    found, limits, gaps = vet(run, go_on=True)
    assert set(found.values()) == {"passed"}
    query = "roots" if "roots" in case else "input_parameters" if "part" in case else case.split()[0]
    assert len(gaps) == 1 and gaps[0].startswith("reachability: ") and f" {query}: " in gaps[0], gaps
    assert any(query in limit for limit in limits), limits
    stops(run, gaps[0])


@pytest.mark.parametrize("tables", [("inputs.inputs",), ("roots.roots", "inputs.inputs")], ids=["no input", "no start"])
def test_a_program_without_known_input_says_what_to_declare_and_what_was_not_found(tmp_path: Path, monkeypatch, tables) -> None:
    run = Run(tmp_path, monkeypatch, declared="src/gone.cpp:Gone::on_message")
    empty(run, *tables)
    run.go()
    (gap,) = vet(run, go_on=True)[2]
    stops(run, gap)
    help_ = "Declare the functions that receive its input, with function and path under [[declared_entry_points.entries]]"
    assert help_ in gap and "data/local-exclusions.toml" in gap and "A restart alone doesn't change this" in gap
    assert gap.endswith("Declared, but not found in this build: Gone::on_message in src/gone.cpp")
    assert any("the declared entry point Gone::on_message in src/gone.cpp matches no function: no function of this build" in text
               for text in run.gaps())

    # What the text asks for helps.
    run = Run(tmp_path / "declared", monkeypatch, metadata=run.metadata, declared="src/parse.cpp:plugin_init")
    empty(run, *tables)
    run.go()
    found, _limits, gaps = vet(run)
    assert gaps == () and found["nobody-calls-it"] == "passed"


@pytest.mark.parametrize("query", ["input_parameters", "input_returned", "pointer_calls"])
def test_a_large_program_in_which_a_query_finds_nothing_holds_nothing_back(tmp_path: Path, monkeypatch, query: str) -> None:
    run = Run(tmp_path, monkeypatch)
    large(run, 1000)
    empty(run, f"{query}.{query}")
    (document,) = run.go()["databases"]
    found, limits, gaps = vet(run, go_on=True)
    assert set(found.values()) == {"passed"}
    assert len(gaps) == 1 and gaps[0].startswith("reachability: ") and f" {query}: " in gaps[0], gaps
    assert "is empty although the query finished and the program has 1000 functions with a body. That can be right" in gaps[0]
    assert f'add "{SERVER}:{query}" to accepted_empty_tables' in gaps[0] and "a restart alone doesn't change it" in gaps[0]
    assert any(query in limit for limit in limits), limits
    assert document["rows"][query] == 0 and retry_required(run) is False
    stops(run, gaps[0])

    run.containers.runs.clear()
    run.go()
    assert vet(run, "restarted", go_on=True)[2] == gaps
    assert run.containers.runs == []


@pytest.mark.parametrize("query", ["input_parameters", "input_returned", "pointer_calls"])
def test_an_accepted_empty_table_needs_no_query_again(tmp_path: Path, monkeypatch, query: str) -> None:
    run = Run(tmp_path, monkeypatch)
    large(run, 1000)
    empty(run, f"{query}.{query}")
    run.go()
    run.containers.runs.clear()
    run = Run(tmp_path / "accepted", monkeypatch, metadata=run.metadata, accepted_empty_tables=[f"{SERVER}:{query}"])
    (document,) = run.go()["databases"]
    assert run.containers.runs == [] and document["producer"]["accepted_empty"] == [query] and document["rows"][query] == 0
    assert any(f"{query}.{query} is empty" in gap and "The operator accepted that for this database" in gap for gap in run.gaps())
    found, _limits, gaps = vet(run, "accepted")
    assert gaps == () and found["nobody-calls-it"] == "no_route_found"


@pytest.mark.parametrize("entry", [f"{CLIENT}:input_parameters", f"{SERVER}:input_returned"], ids=["other database", "other table"])
def test_an_accepted_table_covers_nothing_else(tmp_path: Path, monkeypatch, entry: str) -> None:
    run = Run(tmp_path, monkeypatch, accepted_empty_tables=[entry])
    large(run, 1000)
    empty(run, "input_parameters.input_parameters")
    (document,) = run.go()["databases"]
    assert document["producer"]["accepted_empty"] == [] and document["producer"]["missing"] == ["input_parameters"]
    if SERVER in entry:
        assert any("names input_returned of this database without need: the table has rows" in gap for gap in run.gaps())
    else:
        assert run.events("PROGRAM_ACCEPTED_TABLES_UNUSED")[0]["entries"] == [entry]
    stops(run, " input_parameters: ")


@pytest.mark.parametrize("kinds, stopped", [(("local", "command_line"), False), (("command_line", "ipc"), True),
                                            (("command_line", "comand_line"), True), ((), True)],
                         ids=["not followed", "followed", "unknown", "none"])
def test_empty_tables_are_right_if_no_input_is_of_a_kind_that_is_followed(tmp_path: Path, monkeypatch, kinds, stopped: bool) -> None:
    run = Run(tmp_path, monkeypatch, declared="src/parse.cpp:plugin_init")
    large(run, 1000)
    empty(run, "inputs.inputs", "input_parameters.input_parameters", "input_returned.input_returned")
    for kind in kinds:
        add(run, "inputs.inputs", [MAIN, kind, "main", "parameter", "src/main.cpp", 2])
    (document,) = run.go()["databases"]
    assert document["rows"]["input_parameters"] == document["rows"]["input_returned"] == 0
    notices = [gap for gap in run.gaps() if "input_parameters.input_parameters and input_returned.input_returned may be empty" in gap]
    if stopped:
        stops(run, " input_parameters: ", " input_returned: ")
        assert notices == []
    else:
        _found, limits, gaps = vet(run)
        assert gaps == () and document["producer"]["missing"] == [] and limits == []    # the declared function gets outside data
        assert len(notices) == 1 and "only input of the kinds command_line, local, which" in notices[0]


def test_the_kinds_of_input_are_those_of_the_query_pack() -> None:
    text = (Path(__file__).parents[3] / "rules/codeql-program-calls/cpp/Inputs.qll").read_text(encoding="utf-8")
    (followed,) = re.findall(r"predicate untrusted\(string kind\) \{ kind = \[([^]]*)\] \}", text)
    assert set(re.findall(r'"(\w+)"', followed)) == FOLLOWED_INPUT
    named = {kind for kinds in re.findall(r'\b(?:kind|result) = (\[[^]]*\]|"[^"]*")', text) for kind in re.findall(r'"(\w+)"', kinds)}
    assert named == FOLLOWED_INPUT | OTHER_INPUT and not FOLLOWED_INPUT & OTHER_INPUT


def test_a_small_program_without_an_input_function_has_a_gap_that_stops_nothing(tmp_path: Path, monkeypatch) -> None:
    run = Run(tmp_path, monkeypatch, declared="src/parse.cpp:plugin_init")
    empty(run, "inputs.inputs")
    (document,) = run.go()["databases"]
    assert document["rows"]["inputs"] == 0 and vet(run)[2] == ()
    assert sum("the query inputs finished and found no function that reads outside data" in gap for gap in run.gaps()) == 1


@pytest.mark.parametrize("functions, empty_query", [(1000, ""), (999, "input_parameters")])
def test_a_program_that_has_every_table_or_is_small_is_held_back(tmp_path: Path, monkeypatch, functions: int, empty_query: str) -> None:
    run = Run(tmp_path, monkeypatch)
    large(run, functions)
    if empty_query:
        empty(run, f"{empty_query}.{empty_query}")
    run.go()
    found, _limits, gaps = vet(run)
    assert gaps == () and found == {"called": "passed", "nobody-calls-it": "no_route_found"}


@pytest.mark.parametrize("query", ["calls", "functions", "gaps", "roots"])
def test_without_a_required_query_there_is_no_store(tmp_path: Path, monkeypatch, query: str) -> None:
    run = Run(tmp_path, monkeypatch)
    run.containers.fail(query)
    with pytest.raises(Exception, match=query):
        run.go()
    found, _limits, gaps = vet(run, go_on=True)
    assert set(found.values()) == {"passed"} and len(gaps) == 1
    stops(run, gaps[0])


def test_compile_errors_and_unknown_calls_dont_stop_the_vetting(tmp_path: Path, monkeypatch) -> None:
    run = Run(tmp_path, monkeypatch)
    add(run, "gaps.gaps", ["compile_error", "src/main.cpp", 2, "expected a ;"], ["compile_error", "src/parse.cpp", 21, "unknown type"])
    add(run, "calls.calls", call(MAIN, "", "unresolved_pointer"))
    run.go()
    found, _limits, gaps = vet(run)
    assert gaps == () and found["called"] == "passed" and found["nobody-calls-it"] != "passed"


def test_a_complete_store_holds_what_nobody_calls(tmp_path: Path, monkeypatch) -> None:
    run = Run(tmp_path, monkeypatch)
    run.go()
    assert vet(run) == ({"called": "passed", "nobody-calls-it": "no_route_found"}, [], ())


def test_a_restart_makes_only_the_failed_part_again_and_then_holds(tmp_path: Path, monkeypatch) -> None:
    run = Run(tmp_path, monkeypatch)
    one_part_fails(run)
    run.go()
    assert retry_required(run) is True
    stops(run, "input_parameters")
    run.containers.repair()
    run.containers.too_much = lambda *_args: False
    run.containers.pages.clear()
    run.go()
    assert run.containers.pages and all(page[0] % 8 == 3 for page in run.containers.pages), run.containers.pages
    assert retry_required(run) is False
    assert vet(run, "again")[0]["nobody-calls-it"] == "no_route_found"


OLD = "int old(char *text) {\n  return text[0];\n}\n"


def imported(folder: Path, monkeypatch, *, log: str | None = "", declared: bool = False) -> tuple[Run, list[str]]:
    """A run with an imported database whose build didn't compile ``src/old.cpp`` and ``src/old.h``, and the files that it compiled."""
    monkeypatch.setattr(container.Database, "compiled_files", COMPILED_FILES)
    run = Run(folder, monkeypatch, source={**SOURCE, "src/old.cpp": OLD, "src/old.h": OLD},
              clean_full_builds=[SERVER] if declared else [])
    plan = next((run.root / "jobs").rglob("plan.json"))
    document = json.loads(plan.read_text())
    document["scopes"][0].update(mode="imported", external_database_id="nightly", external_database_path="/databases/nightly")
    plan.write_text(json.dumps(document))
    compiled = [path for path in SOURCE if path.endswith(".cpp")]
    logs = run.databases[0] / "log/extractor"
    logs.mkdir(parents=True)
    for number, path in enumerate(compiled if log is not None else ()):
        (logs / f"{number}.log").write_text("[E 0] Current directory: /workspace/build\n[E 0] Command: extractor --mimic g++ -c "
                                            f"../{path}\n[E 0] Processed command line: extractor -- ../{path}\n")
    if log:
        (logs / "more.log").write_text(log)
    return run, compiled


@pytest.mark.parametrize("log, outcome", [("", "file_not_built"), ("[E 0] Current directory: /workspace\n", "passed"), (None, "passed")],
                         ids=["complete", "a log without a command", "no logs"])
def test_an_imported_database_shows_which_files_its_build_compiled(tmp_path: Path, monkeypatch, log: str | None, outcome: str) -> None:
    run, compiled = imported(tmp_path, monkeypatch, log=log, declared=True)
    run.go()
    assert set(vet(run, path="src/old.cpp")[0].values()) == {outcome}
    assert any(f"{len(compiled)} compiled files comes from the extractor's logs" in gap for gap in run.gaps()) is (log == "")
    assert any("no compile list" in gap for gap in run.gaps()) is (log != "")
    assert vet(run, "built")[0]["called"] == "passed"


def add_pdb(run: Run, monkeypatch, files: list[str], *, damaged: bool = False, stripped: bytes = b"") -> None:
    """The build of the run made the database "nightly" and a PDB that names ``files``. ``stripped`` is the identity of the link that
    a second PDB without source files comes from; that of the first PDB is zeros."""
    names = b"\0" + b"".join(f"/workspace/{path}".encode() + b"\0" for path in ["src/parse.h", *files])
    info = (struct.pack("<III", 20000404, 1, 1) + bytes(16) + struct.pack("<I", 8) + b"/names\0\0"
            + struct.pack("<IIII", 1, 1, 1, 1) + struct.pack("<III", 0, 0, 2) + bytes(4))
    path = run.root / "build/program.pdb"
    path.parent.mkdir()
    path.write_bytes(b"not a PDB" if damaged else _msf([b"", info, struct.pack("<3I", 0xeffeeffe, 1, len(names)) + names + bytes(8)]))
    if stripped:
        info = struct.pack("<III", 20000404, 1, 1) + stripped + struct.pack("<I", 0) + struct.pack("<IIII", 0, 1, 0, 0) + bytes(4)
        path.with_name("a.stripped.pdb").write_bytes(_msf([b"", info]))
    monkeypatch.setattr(codeql_job, "_receipt_map", lambda _unit: {"build": {
        "build_unit_id": "game", "captured_codeql_database": {"id": "nightly"},
        "artifacts": [{"kind": "debug-information", "format": "pdb", "path": f"build/{pdb.name}", "sha256": file_sha256(pdb)}
                      for pdb in sorted(path.parent.glob("*.pdb"))]}})


@pytest.mark.parametrize("named, declared, outcome, shown_by, gap", [
    ("compiled", False, "file_not_built", "debug symbols", "debug symbols name no other file"),
    ("all", False, "passed", "not shown", "name 1 more source files, .*: src/old.cpp[^.]"),
    ("header", False, "file_not_built", "debug symbols", r"name no other source file\. .+ doesn't have \(1\), .+: src/old.h"),
    ("header and source", False, "passed", "not shown", "name 2 more source files, .*: src/old.cpp, src/old.h"),
    ("all", True, "passed", "not shown", "src/old.cpp. clean_full_builds says"),
    ("other", False, "passed", "not shown", f"the PDBs name only 0 of these files.*\"{SERVER}\" to clean_full_builds"),
    ("other", True, "file_not_built", "operator", "only declared .*: the PDBs name only 0"),
    ("damaged", False, "passed", "not shown", "the PDB program.pdb can.+ be read"),
    ("none", False, "passed", "not shown", "the run has no PDB of this build"),
    ("stripped copy", False, "file_not_built", "debug symbols", "debug symbols name no other file"),
    ("stripped copy of all", False, "passed", "not shown", "name 1 more source files, .*: src/old.cpp[^.]"),
    ("stripped only", False, "passed", "not shown", "the PDB a.stripped.pdb can.+ be read: no name table"),
])
def test_a_file_counts_as_not_built_only_if_the_build_is_shown_to_be_whole(tmp_path: Path, monkeypatch, named: str, declared: bool,
                                                                          outcome: str, shown_by: str, gap: str) -> None:
    run, compiled = imported(tmp_path, monkeypatch, declared=declared)
    if named != "none":
        everything = [*compiled, "SRC/Old.cpp"]
        files = {"compiled": compiled, "all": everything, "header": [*compiled, "src/Old.h"],
                 "header and source": [*everything, "src/old.h"], "stripped copy": compiled, "stripped copy of all": everything,
                 "stripped only": compiled}.get(named, [])
        add_pdb(run, monkeypatch, files, damaged=named == "damaged",
                stripped=bytes(16) if "copy" in named else b"\1" * 16 if "stripped" in named else b"")
    run.go()
    assert set(vet(run, path="src/old.cpp")[0].values()) == {outcome}
    assert set(vet(run, "header", path="src/old.h")[0].values()) == {"passed" if named == "header" else outcome}
    assert any(re.search(gap, text) for text in run.gaps()), run.gaps()
    (manifest,) = run.metadata.glob("program-stores/*/manifest-*.json")
    assert json.loads(manifest.read_text())["producer"]["whole_build"] == shown_by
    assert vet(run, "built")[0]["called"] == "passed"
