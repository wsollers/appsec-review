"""Functions that call code outside their model, compared with the answers the real code gave.

The small C++ functions here call others that the model leaves outside although the unit defines them,
as an assumption about a function of the target does.
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

from appsec_review.container_runtime.catalog import load_catalog
from appsec_review.container_runtime.executor import ContainerExecutor
from appsec_review.jobs.job_lean_correspondence.broken import input_sha256, replays
from appsec_review.lean.compare import run
from appsec_review.lean.compare.answers import At, read_answers
from appsec_review.lean.compare.controls import CONTROLS, printer_for
from appsec_review.lean.compare.inputs import read_case
from appsec_review.lean.compare.judge import Run, ended_itself
from appsec_review.lean.compare.run import Comparer, Comparison, recorded
from appsec_review.lean.contracts import LEAN_IMAGE_TAG_DEFAULT
from appsec_review.lean.determination.frame import Code
from appsec_review.lean.determination.model import ModelVariable
from appsec_review.lean.determination.outside import Outside, Signature
from appsec_review.lean.extract.capture import CompileUnit, capture
from appsec_review.lean.extract.leanprint import Printer
from appsec_review.lean.extract.library import LeanBuild, Library
from appsec_review.lean.extract.translate import Project
from appsec_review.lean.runner import LeanContainerRunner

ROOT = Path(__file__).resolve().parents[3]
UNIT = "a.cpp"
SOURCE = """#include <cerrno>
#include <cstdlib>
#include <stdexcept>
#include <unistd.h>
struct Node {
  int value;
  Node *next;
};
extern "C" {
void fill(char *p, unsigned char n) {
  for (int i = 0; i < n % 4; i++) p[i] = char(n);
}
Node *make(int value) { return new Node{value, nullptr}; }
void drop(Node *p) { delete p; }
void join(Node *a, Node *b) { a->next = b; }
void half(int *p) { p[0] = 7; }
struct Found {
  Node *at;
  bool set;
};
Found find(Node *p, int value) { return p->value == value ? Found{p, true} : Found{nullptr, false}; }
unsigned refuse(unsigned n) {
  if (n & 1) throw std::runtime_error("odd");
  return n;
}
void fail(int *p, int v) {
  *p = v;
  if (v < 0) throw std::runtime_error("negative");
}

int use_fill(char *p, unsigned char n) {
  fill(p, n);
  return p[0];
}
int use_node(short v) {
  Node *a = make(v), *b = make(v + 1);
  a->next = b;
  int sum = a->value + a->next->value;
  drop(b);
  drop(a);
  return sum;
}
int use_join(short v) {
  Node a{v, nullptr}, b{v + 1, nullptr};
  join(&a, &b);
  return a.next->value;
}
int use_half(bool unset) {
  int a[3];
  half(a);
  return a[unset ? 2 : 0];
}
int use_find(Node *p, bool same) {
  Found found = find(p, same ? p->value : 1);
  return found.set ? found.at->value : -1;
}
unsigned use_refuse(unsigned n) { return refuse(n) + refuse(n * 2); }
int use_fail(short v) {
  int got = 0;
  fail(&got, v);
  return got;
}
long use_atol(const char *p) { return atol(p); }
bool use_getenv(unsigned char n) {
  const char *text = getenv(n % 2 ? "PATH" : "LX_NOT_SET");
  return text && *text;
}
int seen;
void note(int v) { seen = v; }
int use_note(short v) {
  seen = 1;
  note(v);
  return seen + (v > 3);
}
int attempt(int v) {
  if (v % 2 == 0) return v;
  errno = v % 3 ? EAGAIN : EINTR;
  return -1;
}
int use_errno(short v) {
  errno = 0;
  int got = attempt(v);
  return errno == EINTR ? -2 : got;
}
int use_system(const char *p) { return system(p); }
int first(const char *p) { return *p; }
int use_pointer(const char *p, unsigned char n) {
  int (*f)(const char *) = n % 4 ? first : system;
  return n % 4 == 3 ? n : f(p);
}
double first_half(const char *p) { return *p / 2.0; }
double first_whole(const char *p) { return *p; }
int use_double(const char *p, unsigned char n) {
  double (*f)(const char *) = n % 4 ? first_whole : first_half;
  return n % 4 == 3 ? n : f(p) > 8;
}
void leave(int *p, unsigned char n) {
  *p = n;
  if (n % 4 == 0) _exit(n);
}
int use_leave(int *p, unsigned char n) {
  leave(p, n);
  return *p + 1;
}
int look(const void *p) { return p != nullptr; }
int use_local(int x, int *out) {
  int v = x;
  *out = x;
  return look(&v);
}
struct Text {
  char kind;
  const char *text;
};
int use_text(char kind) {
  Text t{kind, kind % 2 ? "odd" : "even"};
  return look(&t);
}
int use_unset(unsigned char n) {
  int sum = 0;
  for (int i = 0; i < n % 4; i++) {
    int v[3];
    v[i] = n;
    sum += look(v);
  }
  return sum;
}
// The call comes before a value that nobody sets is read, in the second one with a wrong store between them.
int use_late(int x) {
  int v;
  if (x >= 3) note(x);
  return v > 0 ? 1 : 2;
}
int use_late_store(int x) {
  int v;
  char a[3];
  if (x >= 3) {
    note(x);
    a[x] = 1;
  }
  return v > 0 ? 1 : 2;
}
int use_early(int *p, unsigned char n) {
  for (int i = 0; i < n % 4; i++) look(p);
  return p[n % 8];
}
}
"""
BOUNDARY = (
    *("fill", "make", "drop", "join", "half", "find", "refuse", "fail", "note", "attempt"),
    *("first", "first_half", "first_whole", "leave", "look"),
)
NAMES = (
    *("use_fill", "use_node", "use_join", "use_half", "use_find"),
    *("use_refuse", "use_fail", "use_atol", "use_getenv", "use_note", "use_errno"),
    *("use_local", "use_text"),
)
#: The ones that call nothing for some inputs.
SOMETIMES = ("use_unset", "use_early")

#: Each function as it is compiled, what it really does, and a wrong description with the clause that shows it.
DESCRIBED = {
    "fill": (
        "void (ptr, i8)",
        "returns; requires writable(arg1, 3); changes arg1, 3",
        ("returns; requires writable(arg1, 3); changes arg1, 1", "changes"),
    ),
    "make": (
        "ptr (i32)",
        "returns; creates; ensures created(result) ∧ from_heap(result) ∧ writable(result, 16) ∧ u32(result) = arg1.toNat",
        ("returns; ensures result ≠ null", "creates"),
    ),
    "drop": ("void (ptr)", "returns; releases arg1", ("returns; requires readable(arg1, 16)", "releases")),
    "join": (
        "void (ptr, ptr)",
        "returns; changes arg1 + 8, 8; ensures ptr(arg1 + 8) = arg2",
        ("returns; changes arg1 + 8, 8; ensures ptr(arg1 + 8) = arg1", "ensures"),
    ),
    "half": (
        "void (ptr)",
        "returns; changes arg1, 4; ensures u32(arg1) = 7",
        ("returns; changes arg1, 4; ensures u32(arg1) = 8", "ensures"),
    ),
    "refuse": (
        "i32 (i32)",
        "returns or throws; ensures result.toNat = arg1.toNat",
        ("returns; ensures result.toNat = arg1.toNat", "returns"),
    ),
    "fail": (
        "void (ptr, i32)",
        "throws; requires arg2.toInt < 0; changes arg1, 4",
        ("throws; requires arg2.toInt ≠ 1; changes arg1, 4", "throws"),
    ),
    "find": (
        "{ptr, i8} (ptr, i32)",
        "returns; requires readable(arg1, 4); ensures result.1 = null ∧ result.2.toNat = 0"
        " ∨ result.1 = arg1 ∧ result.2.toNat = 1",
        ("returns; requires readable(arg1, 4); ensures result.1 = arg1", "ensures"),
    ),
    # The wrong one says the same, but about code that can't write the variable.
    "note": ("void (i32)", "returns", ("returns", "changes")),
    # The wrong one doesn't say that the call may change errno.
    "attempt": ("i32 (i32)", "returns; ensures result.toInt = -1 ∨ result.toNat = arg1.toNat", ("returns", "changes")),
    "__errno_location": ("ptr ()", "returns; ensures result = errno ∧ unchanged(errno, 4)", None),
    "atol": ("i64 (ptr)", "returns; requires terminated(arg1)", None),
    "getenv": (
        "ptr (ptr)",
        "returns; requires terminated(arg1); ensures result = null ∨ terminated(result)",
        ("returns; requires terminated(arg1); ensures result = null", "ensures"),
    ),
}


SEEN = ModelVariable("seen", "seen", "int", 4, False)


def descriptions() -> list[Outside]:
    out = []
    for symbol, (compiled, right, wrong) in DESCRIBED.items():
        signature = Signature.read(f"{symbol}, compiled as {compiled}, is not modeled.")
        texts = {"right": right, **({"wrong": wrong[0]} if wrong else {})}
        if symbol == "refuse":
            texts["silent"] = "returns or ends; ensures result.toNat = arg1.toNat"
        for kind, text in texts.items():
            # Only a description of library code takes errno to stay the same.
            silent = (kind, symbol) == ("wrong", "attempt")
            code = Code(library=True) if silent else Code(written=() if kind == "wrong" else ("seen",))
            row = Outside.read(f"{kind}:{symbol}", signature, (), text, [SEEN], code)
            out.append(row if silent else row.with_errno())
    return out


@pytest.fixture(scope="module")
def comparer(tmp_path_factory: pytest.TempPathFactory) -> Comparer:
    docker = shutil.which("docker")
    if docker is None:
        pytest.skip("docker is not on this machine")
    for image in (LEAN_IMAGE_TAG_DEFAULT, "appsec-review/tool-native-cpp"):
        if not subprocess.run([docker, "image", "ls", "-q", image], capture_output=True, check=False).stdout:
            pytest.skip(f"the image {image} is not on this machine")
    if not (ROOT / "deploy/dagster/host-pins.toml").is_file():
        pytest.skip("this checkout has no deploy/dagster/host-pins.toml, which pins the images")
    folder = tmp_path_factory.mktemp("outside")
    source = folder / "target"
    source.mkdir()
    (source / UNIT).write_text(SOURCE)
    executor = ContainerExecutor(load_catalog(ROOT), folder)
    captured = capture(
        executor,
        source,
        [CompileUnit(UNIT, str(source), ("clang-18", "-c", str(source / UNIT)))],
        folder / "ir",
    )
    project = Project(BOUNDARY)
    project.add_unit(UNIT, captured.units[UNIT].text())
    build = LeanBuild(LeanContainerRunner(repository_root=ROOT, run_root=folder), folder / "lean")
    return Comparer(Library(project), captured, executor, build, folder / "work", descriptions(), {"silent:refuse"})


@pytest.fixture(scope="module")
def native(comparer: Comparer) -> dict[str, list[Run]]:
    """The native half on its own. It does not wait for Lean."""
    names = (*NAMES, *SOMETIMES, "use_pointer", "use_double", "use_leave")
    plans = [comparer.plan((UNIT, name), 40, 1, 1, answers=True) for name in names]
    assert [p.reason for p in plans if isinstance(p, Comparison)] == []
    kept = [p for p in plans if not isinstance(p, Comparison)]
    folder = comparer.work / "alone"
    folder.mkdir(parents=True)
    lines = [c.line(f"{n}.{i}", n) for n, p in enumerate(kept) for i, c in enumerate(p.cases)]
    runs, _ = comparer.native(UNIT, kept, folder, lines, signs=True)
    assert comparer.notes == []
    return {name: [runs[f"{n}.{i}"] for i in range(40)] for n, name in enumerate(names)}


@pytest.mark.parametrize("name", NAMES)
def test_every_call_has_an_answer(native: dict[str, list[Run]], name: str) -> None:
    for run in native[name]:
        assert run.calls or run.status == "report"
        assert run.status == "report" or all(c.answer for c in run.calls)


def test_a_variable_that_outside_code_sets_is_part_of_its_answer(native: dict[str, list[Run]]) -> None:
    writes = [w for run in native["use_note"] for w in read_answers(recorded(run))[0].writes]
    assert len(writes) > 20
    assert {w.place for w in writes} == {At("p", 0)}


def test_errno_is_a_variable_that_outside_code_sets(native: dict[str, list[Run]]) -> None:
    calls = [read_answers(recorded(run)) for run in native["use_errno"]]
    assert {tuple(c.symbol for c in row) for row in calls} == {("__errno_location", "attempt", "__errno_location")}
    assert {v for row in calls for c in (row[0], row[2]) for v in c.values} == {At("p", 0)}
    assert {w.data[0] for row in calls for w in row[1].writes} == {4, 11}


def test_code_outside_the_model_may_load_the_unused_bytes_of_a_struct(native: dict[str, list[Run]]) -> None:
    """``find`` returns a struct with seven bytes that nobody sets."""
    found = [run.memory for run in native["use_find"] if run.memory]
    assert not [m for m in found if m.report.get("tool") == "memory"]
    assert len([m for m in found if m.status == "ok"]) > 20


def test_native_stops_where_a_pointer_leads_to_a_function_that_must_not_run(native: dict[str, list[Run]]) -> None:
    runs = native["use_pointer"]
    stopped = [run for run in runs if run.status == "refused"]
    assert {run.detail for run in stopped} == {"system"} and len(stopped) > 4
    assert {run.memory.status for run in stopped if run.memory} == {"refused"}
    assert {c.detail.split()[0] for run in runs for c in run.calls} == {"first"}
    assert [run for run in runs if run.status == "ok" and not run.calls]


def test_native_stops_where_a_pointer_leads_to_a_call_that_no_answer_can_hold(native: dict[str, list[Run]]) -> None:
    runs = native["use_double"]
    assert {run.detail for run in runs if run.status == "refused"} == {"first_half", "first_whole"}
    # The memory build stops there too. Past it, its calls could not be counted against those of the model.
    assert {run.memory.status for run in runs if run.status == "refused" and run.memory} == {"refused"}
    assert {(run.status, len(run.calls)) for run in runs} == {("ok", 0), ("refused", 0)}


def test_a_call_shows_which_bytes_of_a_local_variable_are_not_set(native: dict[str, list[Run]]) -> None:
    """The variable is another one in each round of the loop, so what the last round stored is gone."""
    seen = [bytes.fromhex(b.data) for run in native["use_unset"] for c in run.calls for b in c.regions.values() if b.stack]
    assert {tuple(part == b"\xbe" * 4 for part in (v[:4], v[4:8], v[8:])) for v in seen} == {
        (False, True, True), (True, False, True), (True, True, False)}


def test_outside_code_that_ends_the_program_leaves_its_call_open(native: dict[str, list[Run]]) -> None:
    ended = [run for run in native["use_leave"] if ended_itself(run.report)]
    assert len(ended) > 4
    assert {(len(run.calls), run.calls[0].answer, bool(run.regions)) for run in ended} == {(1, None, True)}


@pytest.fixture(scope="module")
def results(comparer: Comparer) -> dict[str, Comparison]:
    found = comparer.compare(UNIT, [*NAMES, *SOMETIMES, "use_system", "use_pointer", "use_double", "use_leave"], count=40, seed=1, controls=12)
    return {r.key[1]: r for r in found}


@pytest.mark.parametrize("name", [*NAMES, *SOMETIMES])
def test_both_sides_agree(results: dict[str, Comparison], name: str) -> None:
    r = results[name]
    assert (r.reason, r.mismatches, dict(r.failed)) == ("", [], {})
    assert r.agreed > sum(r.inconclusive.values())
    assert sum(r.recorded.values()) > 0


def test_wrong_answers_are_noticed(results: dict[str, Comparison]) -> None:
    """Each way to get outside code wrong is seen in some function, and missed in none that shows it."""
    ways = [c for r in results.values() for c in r.wrong_models if "outside code" in c.name]
    assert [c.name for c in ways if not c.detected] == []
    assert len({c.name for c in ways}) == 3


@pytest.fixture(scope="module")
def each(comparer: Comparer) -> dict[str, Comparison]:
    """Wrong models that differ from the right one in a single place."""

    def choose(counted: Printer, count: int) -> list[tuple[str, Printer]]:
        rules = [c for c in CONTROLS if c.rule in ("storeInt", "storePtr", "address", "ext")]
        uses = [(c, k) for c in rules for k in range(getattr(counted, c.table).count[c.rule])]
        return [(f"{c.name}, use {k + 1}", printer_for(c, k)) for c, k in uses]

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(run, "choose", choose)
        found = comparer.compare(UNIT, ["use_local", "use_text", "use_unset"], count=40, seed=1)
    return {r.key[1]: r for r in found}


@pytest.mark.parametrize("name", ["use_local", "use_text", "use_unset"])
def test_a_lost_store_to_a_local_variable_shows_at_the_call_that_gets_it(each: dict[str, Comparison], name: str) -> None:
    assert (each[name].reason, each[name].mismatches) == ("", [])
    assert len(each[name].wrong_models) > 3
    assert [c.name for c in each[name].wrong_models if not c.detected] == []


LATE = ("use_late", "use_late_store")


@pytest.fixture(scope="module")
def late(comparer: Comparer) -> dict[str, Comparison]:
    """With ``x > 3`` instead of ``x >= 3`` as the only wrong model."""
    named = {c.name: c for c in CONTROLS}
    wrong = "a signed comparison excludes equality"
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(run, "choose", lambda *_: [(wrong, printer_for(named[wrong], 0))])
        found = comparer.compare(UNIT, LATE, count=120, seed=1)
    return {r.key[1]: r for r in found}


@pytest.mark.parametrize("name", LATE)
def test_a_missing_call_before_an_unset_read_is_a_difference(late: dict[str, Comparison], name: str) -> None:
    """The error alone is the same on both sides. A finding about the call would wrongly be refuted."""
    r = late[name]
    assert (r.reason, r.mismatches, dict(r.failed)) == ("", [], {})
    assert r.errors["uninitRead"] > 40 and r.agreed > sum(r.inconclusive.values())
    assert [(c.name, c.detected) for c in r.wrong_models] == [("a signed comparison excludes equality", True)]


def test_a_model_that_stops_says_how_many_calls_it_made_before(results: dict[str, Comparison]) -> None:
    assert results["use_early"].errors["oobRead"] > 0


def test_a_value_that_outside_code_never_sets_is_reported(results: dict[str, Comparison]) -> None:
    assert results["use_half"].errors["uninitRead"] > 0


def caller(symbol: str) -> str:
    return {"make": "use_node", "drop": "use_node", "attempt": "use_errno", "__errno_location": "use_errno"}.get(symbol, f"use_{symbol}")


@pytest.mark.parametrize("symbol", DESCRIBED)
def test_a_correct_description_holds_in_every_call(results: dict[str, Comparison], symbol: str) -> None:
    checks = results[caller(symbol)].described[f"right:{symbol}"]
    assert (checks.not_run, checks.contradictions, checks.undecided) == ("", [], {})
    assert checks.checked > 0


@pytest.mark.parametrize("symbol", [s for s, row in DESCRIBED.items() if row[2]])
def test_a_wrong_description_is_contradicted_by_the_clause_that_is_wrong(
    results: dict[str, Comparison], symbol: str
) -> None:
    checks = results[caller(symbol)].described[f"wrong:{symbol}"]
    assert checks.contradicted > 0
    assert {c.clause for c in checks.contradictions} == {DESCRIBED[symbol][2][1]}
    kept = [(c.case, read_case(c.case)) for c in checks.contradictions]
    assert all(case.line("case", 0) == text and not case.answers for text, case in kept), "it can run again"


def test_an_input_that_broke_one_text_shows_what_another_says_about_the_same_call(
    comparer: Comparer, results: dict[str, Comparison]
) -> None:
    broke = results["use_fill"].described["wrong:fill"].contradictions[0]
    done, = comparer.compare(UNIT, ["use_fill"], 4, 2, 1, {"use_fill": [broke.case]})
    again = replays(done.transcript)[input_sha256(broke.case)]
    said = {(assumption, result) for assumption, call, result, _ in again.calls if call == broke.call}
    assert said == {("wrong:fill", "contradicted"), ("right:fill", "kept")}


def test_a_call_that_the_description_leaves_out_counts_neither_way(results: dict[str, Comparison]) -> None:
    """The buffer of ``fill`` is often too short, and ``atol`` gets texts that never end."""
    assert results["use_fill"].described["right:fill"].not_covered > 0
    assert results["use_atol"].described["right:atol"].not_covered > 0


def test_a_description_that_leaves_out_exceptions_is_neither_kept_nor_broken_by_one(results: dict[str, Comparison]) -> None:
    checks = results["use_refuse"].described["silent:refuse"]
    assert (checks.not_run, checks.contradictions) == ("", [])
    assert checks.checked > 0 and checks.not_covered > 0


def test_a_function_that_must_not_run_is_refused(results: dict[str, Comparison]) -> None:
    assert "system" in results["use_system"].reason


def test_a_call_that_native_did_not_make_is_no_agreement(results: dict[str, Comparison]) -> None:
    r = results["use_pointer"]
    assert (r.reason, r.mismatches, dict(r.failed)) == ("", [], {})
    assert r.inconclusive["the answer of system is not recorded"] > 0
    assert r.agreed > 0 and r.recorded["first"] > 0 and dict(r.recorded) == {"first": r.recorded["first"], "system": 0}


def test_a_call_that_no_answer_can_hold_is_no_agreement(results: dict[str, Comparison]) -> None:
    r = results["use_double"]
    assert (r.reason, r.mismatches, dict(r.failed)) == ("", [], {})
    assert r.agreed > 0 and dict(r.recorded) == {"first_half": 0, "first_whole": 0}
    assert sum(r.inconclusive[f"the answer of {name} is not recorded"] for name in r.recorded) > 0


def test_a_call_that_ended_the_program_is_no_agreement(results: dict[str, Comparison]) -> None:
    r = results["use_leave"]
    assert (r.reason, r.mismatches, dict(r.failed)) == ("", [], {})
    assert r.inconclusive["leave did not come back from the call"] > 0 and r.agreed > 0
