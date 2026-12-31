"""Evidence from the index of a linked binary, on made-up programs."""
from __future__ import annotations

import json
import sqlite3
from collections import Counter
from collections.abc import ItemsView, KeysView, ValuesView
from random import Random

import pytest

from appsec_review.reachability import Program, binary_index, query, query_pairs
from appsec_review.reachability.__main__ import main
from appsec_review.reachability.binary_index import LAMBDAS, NO_CALLER, ONLY_HERE, SHARED, UNSURE, WEAK, _short_names, write_evidence
from appsec_review.reachability.export import load_export
from appsec_review.reachability.recorded_index import RecordedIndex, record
from appsec_review.reachability.peelf_index import (
    ADDRESS, DIRECT, FOLLOWED, JUMP_IMPORT, JUMP_INTO, JUMP_NAMELESS, JUMP_OUTSIDE, JUMP_REGISTER, JUMP_START, JUMP_UNKNOWN, JUMP_UNREAD,
    NO_TARGET, SIGNATURE, SINGLE, STORED, UNKNOWN_KIND, VIRTUAL, VIRTUAL_LACKING, WRITER, Absent, Callers, Code, PeelfIndex, Result, Site, Symbol,
)

ONE, TWO, OTHER = "1" * 64, "2" * 64, "3" * 64
FILE, BUILT = "src/a.cpp", "D:\\Work\\Src\\a.cpp"
LAMBDA = "run::lambda_9"


def key(name, line):
    return f"k2|{FILE}:{line}:1:{name}()"


class Case:
    """An export of the source with these functions: name and line, and more if needed."""

    def __init__(self, folder, functions, opened=(), gaps=(), direct=(), taken=()):
        self.folder = folder
        self.export, self.store = folder / "export", folder / "store.sqlite"
        self.export.mkdir()
        self.keys = {}
        rows = []
        for at, (name, line, *more) in enumerate(functions):
            extra = dict(more[0]) if more else {}
            label = extra.pop("label", name)
            self.keys[label] = key(name, line) if label == name else f"{key(name, line)}#{at}"
            rows.append({"key": self.keys[label], "name": name, "path": FILE, "start_line": line, "end_line": line, "has_body": True,
                         "is_virtual": False, "parameters": 0, "variadic": False, "signature": name, "generated": False, **extra})
        calls = [[self.keys[caller], "", kind, FILE, line, "hook", 0] for caller, line, kind in opened]
        calls += [[self.keys[caller], self.keys[callee], "direct", FILE, 1, "", 0] for caller, callee in direct]
        calls += [[self.keys[user], self.keys[name], "address_taken", FILE, 1, "", 0] for user, name in taken]
        for table, content in {"functions": rows, "calls": calls, "roots": [[rows[0]["key"], "main", FILE, 1]]}.items():
            self.write(self.export / f"{table}.jsonl", content)
        self.write(self.export / "gaps.jsonl", [["callers_not_recorded", FILE, "why", "", self.keys[name], 0] for name in gaps])
        for table in ("inputs", "input_returned", "input_parameters"):
            self.write(self.export / f"{table}.jsonl", ())
        (self.export / "manifest.json").write_text(json.dumps({
            "schema": "x", "key_version": "k2", "database_sha256": "d" * 64, "complete": True,
            "finished": ["inputs", "input_returned", "input_parameters", "pointer_targets"]}), encoding="utf-8")
        load_export(self.export, self.store, build="b")

    @staticmethod
    def write(path, rows):
        path.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")

    def convert(self, index, **options):
        """The counts and rows. The loader has to accept the file too, and ``loaded`` is what it says."""
        output = self.folder / f"evidence{index.binary_sha256[0]}.jsonl"
        self.counts = write_evidence(index, self.store, output, export=self.export, windows_paths=True, **options)
        if not list(index.closed_callers()) and not list(index.absent()):
            # A recording of the index has to give the same evidence. The order of targets that share a place isn't fixed.
            recording, again = self.folder / "recording", self.folder / "again.jsonl"
            for path in (recording, again):
                path.unlink(missing_ok=True)
            record(index, recording)
            write_evidence(RecordedIndex(recording), self.store, again, export=self.export, windows_paths=True, **options)
            assert sorted(again.read_bytes().splitlines()) == sorted(output.read_bytes().splitlines())
        return self.read(output)

    def load(self, evidence, binaries):
        """What the loader did with these files for a build of these binaries."""
        loaded = self.folder / "loaded.sqlite"
        loaded.unlink(missing_ok=True)
        load_export(self.export, loaded, build="b", evidence=evidence, binaries=binaries)
        with Program(loaded) as program:
            return program.meta["evidence"]

    def states(self, *names):
        """Whether input reaches these functions, with the evidence that was read last."""
        output = self.folder / "answers"
        query([self.folder / "loaded.sqlite"], [{"item": name, "function": self.keys[name]} for name in names], output)
        found = {answer["item"]: answer["result"] for answer in map(json.loads, output.read_text(encoding="utf-8").splitlines())}
        return [found[name] for name in names]

    def pair(self, source, target):
        """Whether one function can call the other, with the evidence that was read last."""
        output = self.folder / "pairs"
        query_pairs([self.folder / "loaded.sqlite"], [
            {"item": 1, "from": {"function": self.keys[source]}, "to": {"function": self.keys[target]}}], output)
        return json.loads(output.read_text(encoding="utf-8"))["result"]

    def read(self, output):
        self.loaded = self.load([output], [json.loads(output.read_text(encoding="utf-8").splitlines()[0])["binary_sha256"]])
        self.header, *rows, self.end = map(json.loads, output.read_text(encoding="utf-8").splitlines())
        names = {found: name for name, found in self.keys.items()}
        self.sets = sets = {row["set"]: row["targets"] for row in rows if row["kind"] == "target_set"}
        calls = [(names.get(row["caller"], row["caller"]), row["line"],
                  [names[target] for target in row.get("targets", sets.get(row.get("target_set")))],
                  row["certainty"], row["complete"], row["basis"]) for row in rows if row["kind"] == "call_targets"]
        self.calls = [call for call in calls if call[0] in self.keys]
        self.unnamed = [(caller, *more) for caller, _, *more in calls if caller not in self.keys]
        opened = [(names[row["caller"]], row["basis"], row["calls"]) for row in rows if row["kind"] == "open_call"]
        self.open = {caller: sum(calls for name, _, calls in opened if name == caller) for caller, *_ in opened}
        self.why_open = {(caller, basis) for caller, basis, _ in opened}
        hidden = [(row["basis"], row["calls"]) for row in rows if row["kind"] == "open_calls_without_caller"]
        self.hidden = sum(calls for _, calls in hidden)     # open calls in code that no function of the store may have
        assert hidden == [(NO_CALLER, self.hidden)] * bool(self.hidden) and self.loaded["open_calls_without_caller"] == self.hidden
        assert self.loaded["open_calls_added"] == sum(self.open.values())
        assert self.loaded["open_calls_added_by_basis"].keys() == {basis for _, basis in self.why_open}
        self.others = [{**row, "function": names[row["function"]]} for row in rows if "function" in row]
        return self.calls


class Fake:
    """An index with this code: the functions at each address, and the linkage names there."""

    tool, tool_version, binary, symbols_sha256 = "reader", "1", "bin/app", TWO

    def __init__(self, code, sites=(), others=(), sha256=ONE):
        self.binary_sha256 = sha256
        self.symbols = sorted({symbol for symbols, *_ in code.values() for symbol in symbols} | set(others))
        self.code = {address: Code(tuple(map(self.symbols.index, symbols)), tuple(linkage))
                     for address, (symbols, *linkage) in code.items()}
        self._sites, self._callers, self._absent = sites, (), ()

    def sites(self):
        return [site if isinstance(site, Site) else self.direct(*site) for site in self._sites]

    def gaps(self):
        return {"gaps": {"vtable:no_table": 2}}

    def direct(self, caller, line, target):
        return Site("direct", ((BUILT, line),), (self.symbols.index(caller),), (Result(frozenset((target,)), DIRECT, True),), True)

    def pointer(self, caller, line, targets, basis, proven=False):
        return Site("indirect", ((BUILT, line),), (self.symbols.index(caller),), (Result(frozenset(targets), basis, proven),), True)

    def closed_callers(self):
        return self._callers

    def absent(self):
        return self._absent

    def gone(self, *symbols, references=(), inlined_at=()):
        """These functions provably aren't here."""
        self._absent = [Absent(self.symbols.index(symbol), tuple(map(self.symbols.index, references)),
                               None if inlined_at is None else tuple(map(self.symbols.index, inlined_at)), 0, 0, "linker map")
                        for symbol in symbols]
        return self


def at(name, line, linkage="", column=0):
    return Symbol(name, BUILT, line, linkage, column)


RUN, STEP = at("run", 1), at("step", 2)


# -- functions and direct calls -----------------------------------------------------------------------------
def test_a_direct_call_is_proven(tmp_path):
    case = Case(tmp_path, [("run", 1), ("step", 2)])
    assert case.convert(Fake({1: [[RUN]], 2: [[STEP]]}, [(RUN, 1, 2)])) == [("run", 1, ["step"], "proven", True, DIRECT)]
    assert case.header["binary_sha256"] == ONE and case.end == {"kind": "end", "rows": 1}
    assert case.counts["index"] == {"gaps": {"vtable:no_table": 2}}
    assert case.counts["functions_of_binary"]["matched"] == 2 and case.counts["rows"] == {"call_targets": 1}


def test_a_direct_call_does_not_complete_an_open_call_of_its_line(tmp_path):
    case = Case(tmp_path, [("run", 1), ("step", 2)], [("run", 1, "unresolved_pointer")])
    assert case.convert(Fake({1: [[RUN]], 2: [[STEP]]}, [(RUN, 1, 2)])) == [("run", 1, ["step"], "proven", False, DIRECT)]
    assert case.loaded["open_calls_closed"] == 0


def test_a_target_outside_the_store_makes_the_list_incomplete(tmp_path):
    case = Case(tmp_path, [("run", 1), ("step", 2)])
    index = Fake({1: [[RUN]], 2: [[STEP]], 3: [[at("foreign", 7)]]}, [(RUN, 1, 2), (RUN, 1, 3)])
    assert case.convert(index) == [("run", 1, ["step"], "proven", False, DIRECT)]


def test_joined_code_gives_only_candidates(tmp_path):
    case = Case(tmp_path, [("run", 1), ("one", 2), ("two", 3)])
    index = Fake({1: [[RUN]], 2: [[at("one", 2), at("two", 3)]]}, [(RUN, 1, 2)])
    assert case.convert(index) == [("run", 1, ["one", "two"], "candidate", False, DIRECT + SHARED)]


def test_joined_code_without_lines_is_found_by_its_linkage_names(tmp_path):
    case = Case(tmp_path, [("run", 1), ("one", 2, {"linkage_name": "?one@@YAXXZ"}), ("two", 3, {"linkage_name": "?two@@YAXXZ"})])
    index = Fake({1: [[RUN]], 2: [[Symbol("one"), Symbol("two")], "?one@@YAXXZ", "?two@@YAXXZ"]}, [(RUN, 1, 2)])
    assert case.convert(index) == [("run", 1, ["one", "two"], "candidate", False, DIRECT + SHARED)]


def test_a_linkage_name_of_another_function_means_joined_code(tmp_path):
    case = Case(tmp_path, [("run", 1), ("step", 2)])
    index = Fake({1: [[RUN]], 2: [[STEP], "?other@@YAXXZ"]}, [(RUN, 1, 2)])
    assert case.convert(index) == [("run", 1, ["step"], "candidate", False, DIRECT + SHARED)]


def test_a_partly_known_name_gives_only_candidates(tmp_path):
    case = Case(tmp_path, [("run", 1), ("shop::Cart::step", 2)])
    index = Fake({1: [[RUN]], 2: [[at("Cart::step", 2)]]}, [(RUN, 1, 2)])
    assert case.convert(index) == [("run", 1, ["shop::Cart::step"], "candidate", False, DIRECT + WEAK)]
    assert case.counts["functions_of_binary"]["matched_by_part_of_the_name"] == 1


def test_an_ambiguous_function_may_be_any_of_them_and_is_a_caller_without_a_name(tmp_path):
    case = Case(tmp_path, [("run", 1), ("step", 2, {"label": "a"}), ("step", 2, {"label": "b"})])
    assert case.convert(Fake({1: [[RUN]], 2: [[STEP]]}, [(RUN, 1, 2), (STEP, 2, 1)])) == [
        ("run", 1, ["a", "b"], "candidate", False, DIRECT + UNSURE)]
    assert case.counts["functions_of_binary"]["ambiguous"] == 1
    assert [targets for _, targets, *_ in case.unnamed] == [["run"]]
    assert case.counts["calls"] == {"direct": 2, "target_ambiguous": 1, "unnamed_caller_ambiguous": 1, "rows_proven_incomplete": 1,
                                    "rows_candidate_incomplete": 1}


@pytest.mark.parametrize(("names", "expected"), [
    (("get<int>() const", "get<char>() const"), [("int", ["step"], "proven"), ("char", ["rest"], "proven")]),
    (("get<int>() const", ""), []), (("get<T>()", "get<T>()"), [])], ids=("full-names", "one-missing", "same"))
def test_the_full_name_tells_the_instances_of_a_template_apart(tmp_path, names, expected):
    instances = [("get", 9, {"label": label, "full_name": name}) for label, name in zip(("int", "char"), names, strict=True)]
    case = Case(tmp_path, [("run", 1), ("step", 2), ("rest", 3), *instances])
    first, second = at("get<int>", 9), at("get<char>", 9)
    index = Fake({1: [[RUN]], 2: [[STEP]], 3: [[at("rest", 3)]], 10: [[first]], 11: [[second]]}, [(first, 9, 2), (second, 9, 3)])
    assert [(caller, targets, sure) for caller, _, targets, sure, *_ in case.convert(index)] == expected
    assert case.counts["functions_of_binary"]["ambiguous"] == (0 if expected else 2)
    assert [targets for _, targets, *_ in case.unnamed] == ([] if expected else [["step"], ["rest"]])


def test_the_summary_names_what_the_export_does_not_have(tmp_path):
    case = Case(tmp_path, [("run", 1, {"column": 5, "full_name": "run()"}), ("step", 2, {"column": 5}), ("rest", 3)])
    index = Fake({1: [[RUN]], 2: [[STEP]]}, [(RUN, 1, 2)])
    case.convert(index)
    assert case.counts["missing_in_export"] == {"linkage_name": 3, "column": 1, "full_name": 2}
    without = write_evidence(index, case.store, tmp_path / "without.jsonl", windows_paths=True)
    assert without["missing_in_export"] == {"linkage_name": 3, "column": 3, "full_name": 3}


def test_the_linkage_name_decides_before_the_place(tmp_path):
    functions = [("run", 1), ("step", 2, {"label": "int", "linkage_name": "?step@@YAXH@Z"}),
                 ("step", 2, {"label": "char", "linkage_name": "?step@@YAXD@Z"})]
    case = Case(tmp_path, functions)
    index = Fake({1: [[RUN]], 2: [[at("step", 2, "?step@@YAXD@Z")], "?step@@YAXD@Z"]}, [(RUN, 1, 2)])
    assert case.convert(index) == [("run", 1, ["char"], "proven", True, DIRECT)]


SAME_NAME, HERE = ["step", "Cart::step"], ["step"]


@pytest.mark.parametrize(("symbol", "reason", "targets"), [
    (Symbol("step"), "without_source_line", SAME_NAME), (Symbol("step", "D:\\Work\\Src\\b.cpp", 2), "file_not_in_store", SAME_NAME),
    (at("other", 2), "no_function_there", HERE), (at("step", 5), "no_function_there", SAME_NAME),
    (at("Shop::step", 3), "other_name_there", ["Cart::step"]), (at("step", 2, "?step@@YAXH@Z"), "names_disagree", HERE),
    (at("other", 5), "no_function_there", []), (Symbol("steps"), "without_source_line", []),
], ids=("line", "file", "name", "place", "scope", "linkage", "neither", "other-name"))
def test_functions_without_a_match_are_counted_by_reason(tmp_path, symbol, reason, targets):
    """What the store may have of it is a possible target."""
    case = Case(tmp_path, [("run", 1), ("step", 2, {"linkage_name": "?step@@YAXD@Z"}), ("Cart::step", 3)])
    rows = [("run", 1, targets, "candidate", False, DIRECT + UNSURE)] if targets else []
    assert case.convert(Fake({1: [[RUN]], 2: [[symbol]]}, [(RUN, 1, 2)])) == rows
    assert case.counts["functions_of_binary"]["unmatched"] == {reason: 1}
    assert case.counts["calls"] == {"direct": 1, f"target_{reason}": 1, **({"rows_candidate_incomplete": 1} if rows else {})}


@pytest.mark.parametrize(("linkage", "expected"), [
    ("?step@Cart@shop@@QEAAXH@Z", {"step"}), ("??$get@H@@YAXXZ", {"get"}), ("??0Cart@@QEAA@XZ", {"Cart"}),
    ("??0?$Box@H@@QEAA@XZ", {"Box"}), ("??1Cart@shop@@QEAA@XZ", {"~Cart"}), ("??_GCart@@UEAAPEAXI@Z", {"~Cart"}),
    ("??2@YAPEAX_K@Z", {"operator"}), ("??H@YA?AUv@@U0@0@Z", {"operator+"}), ("??$?HD@@YAXXZ", {"operator+"}),
    ("_ZN4shop4stepEi", {"step"}), ("_ZN3BoxIiE4stepEv", {"step"}), ("_ZN4CartC2Ev", {"Cart"}), ("_ZN4CartD1Ev", {"~Cart"}),
    ("_ZN2v14stepEv", {"v1", "step"}), ("_ZN12_GLOBAL__N_14stepEv", {"step"}), ("_ZN2a12b2D1Ev", {"~b2"}),
    ("_ZZ4mainENKUlvE1_clEv", {"operator("}), ("_ZN3BoxILN3foo3barE3EEplERKS_", {"operator+"}),
    ("_ZN3BoxILf3f80009aEEplERKS_", {"operator+"}), ("_ZN4CartplERKS_", {"operator+"}), ("_Znwm", {"operator"}), ("_ZNK4CartclEv", {"operator("}), ("_ZN4CartaSERKS_", {"operator="}),
    ("step", {"step"}), ("_step", {"step", "_step"}), ("_step@16", {"step"}), ("@step@8", {"step"}), ("step@@V_1.2", {"step"}),
])
def test_the_name_of_a_function_is_found_in_its_linkage_name(linkage, expected):
    """There can be others too, since only the names of the store count."""
    assert expected <= _short_names(linkage)


# -- direct calls without a caller or a place in the store --------------------------------------------------
LEAF, IDLE = at("leaf", 3), at("idle", 4)
OPEN, NOT_REACHED = ["unknown"] * 2, ["not_reachable"] * 2
CALLED = ["unknown"] * 2        # ``run`` calls it, but the store has no untrusted input


def with_leaf(folder, *more, **step):
    """Nothing calls ``step``, and it calls ``leaf``."""
    return Case(folder, [("run", 1), ("step", 2, step), ("leaf", 3), ("idle", 4), *more], direct=[("step", "leaf")])


def like(name, line):
    """What the binary can have of a function on this line of the source that isn't surely that one."""
    linkage = f"?{name}@@YAXXZ"
    return {
        "no-line": [[Symbol(name)]], "line-elsewhere": [[at(name, 60)]], "unknown-file": [[Symbol(name, "D:\\Work\\Src\\b.cpp", line)]],
        "name-of-a-macro": [[at("made_by_macro", line)]], "instance": [[Symbol(f"{name}<int>")]],
        "linkage-name-for-a-name": [[Symbol(linkage)]]}


LIKE = sorted(like("", 0))


@pytest.mark.parametrize("kind", [*LIKE, "only-linkage-name", "of-another-joined-function"])
def test_a_call_to_what_may_be_a_function_of_the_store_can_reach_it(tmp_path, kind):
    """The source analysis doesn't have this call, so without a row nothing would call ``step``."""
    case = with_leaf(tmp_path)
    code = {**like("step", 2), "only-linkage-name": [[], "?step@@YAXXZ"], "of-another-joined-function": [[at("foreign", 9)], "?step@@YAXXZ"]}[kind]
    index = Fake({1: [[RUN]], 2: code, 3: [[LEAF]], 4: [[IDLE]]}, [(RUN, 1, 2)])
    assert case.convert(index) == [("run", 1, ["step"], "candidate", False, DIRECT + UNSURE)]
    assert case.open == {} and case.pair("run", "step") == case.pair("run", "leaf") == "unknown"
    assert case.states("step", "leaf", "idle") == [*OPEN, "not_reachable"]


@pytest.mark.parametrize(("linkage", "name"), [
    ("_ZN2v14stepEv", "v1::step"), ("_ZN4Vec34stepEv", "Vec3::step"), ("_ZN4Vec34stepIiEEvT_", "Vec3::step"),
    ("_ZN2a12b22goEv", "a1::b2::go"), ("_ZN12_GLOBAL__N_14stepEv", "(anonymous namespace)::step")])
def test_a_scope_that_ends_with_a_digit_does_not_hide_the_name_after_it(tmp_path, linkage, name):
    """The length of the next name follows at once, so both read as one number."""
    case = with_leaf(tmp_path, name=name)
    case.convert(Fake({1: [[RUN]], 2: [[], linkage], 3: [[LEAF]]}, [(RUN, 1, 2)]))
    assert case.pair("run", "step") == case.pair("run", "leaf") == "unknown" and case.states("step", "leaf") == OPEN


@pytest.mark.parametrize("symbol", [at("shown", 50, "?step@@YAXXZ"), at("idle", 4, "?step@@YAXXZ")], ids=("nothing-there", "another-there"))
def test_the_linkage_name_of_a_target_counts_even_if_name_and_place_are_others(tmp_path, symbol):
    case = with_leaf(tmp_path, linkage_name="?step@@YAXXZ")
    [(_, _, targets, certainty, *_)] = case.convert(Fake({1: [[RUN]], 2: [[symbol]]}, [(RUN, 1, 2)]))
    assert "step" in targets and certainty == "candidate"
    assert case.pair("run", "leaf") == "unknown" and case.states("step", "leaf") == OPEN


def test_functions_with_only_the_name_in_common_share_one_list(tmp_path):
    """A name such as ``get`` can have thousands of functions, and as many targets that aren't certain."""
    case = Case(tmp_path, [("run", 1), *((f"Class{number}::get", 100 + number) for number in range(40)),
                           *((f"place{number}", 200 + number) for number in range(30))])
    index = Fake({1: [[RUN]], **{10 + number: [[at(f"Shop{number}::get", 200 + number)]] for number in range(30)}},
                 [(RUN, 1, 10 + number) for number in range(30)])
    lists = [targets for _, _, targets, *_ in case.convert(index)]
    assert sorted(map(len, lists)) == [1] * 30 + [40] and {name for [name, *more] in lists if not more} == {f"place{n}" for n in range(30)}


@pytest.mark.parametrize(("name", "instances"), [
    ("Box<T>::step", ("Box<int>::step", "Box<short>::step")), ("step", ("step<int>", "step<short>"))], ids=("class", "function"))
def test_an_instance_of_a_template_can_be_the_one_of_the_store(tmp_path, name, instances):
    case = with_leaf(tmp_path, name=name)
    index = Fake({1: [[RUN]], **{address: [[at(name, 2)]] for address, name in enumerate(instances, 2)}}, [(RUN, 1, 2)])
    assert case.convert(index) == [("run", 1, ["step"], "candidate", False, DIRECT + UNSURE)]
    assert case.counts["functions_of_binary"]["matched"] == 1
    assert case.pair("run", "step") == case.pair("run", "leaf") == "unknown" and case.states("step", "leaf") == OPEN


def test_each_target_that_is_not_certain_has_its_own_list(tmp_path):
    """Else the certain targets would share their fate, and the lists would grow with each other."""
    case = with_leaf(tmp_path)
    index = Fake({1: [[RUN]], 2: [[Symbol("step")]], 3: [[LEAF]], 4: [[Symbol("idle")]]}, [(RUN, 1, target) for target in (2, 3, 4)])
    assert case.convert(index) == [("run", 1, ["leaf"], "proven", False, DIRECT), *(
        ("run", 1, [name], "candidate", False, DIRECT + UNSURE) for name in ("step", "idle"))]


def test_a_target_that_is_not_certain_stays_open_for_other_callers_too(tmp_path):
    """Neither side of the call is certain. A row for each reason is enough, however many calls there are."""
    case = with_leaf(tmp_path)
    index = Fake({1: [[RUN]], 2: [[Symbol("step")]], 5: [[HIDDEN]]})
    index._sites = [call((index.symbols.index(HIDDEN),))] * 3 + [call((index.symbols.index(RUN),))] * 2
    assert case.convert(index) == [("run", 0, ["step"], "candidate", False, DIRECT + UNSURE)]
    assert [(targets, certainty) for _, targets, certainty, *_ in case.unnamed] == [(["step"], "candidate")]
    assert case.states("step", "leaf") == OPEN and case.counts["unnamed_callers"]["functions"] == 1


def test_a_pointer_that_may_have_a_function_of_the_store_can_reach_it(tmp_path):
    case = with_leaf(tmp_path)
    index = through_pointer(RUN, 1, (2,))
    index.code[2] = Code((), ("?step@@YAXXZ",))
    case.convert(index)
    assert case.open == {"run": 1} and case.pair("run", "leaf") == "unknown"


def call(owners, target=2, lines=((BUILT, 50),), around=None):
    return Site("direct", lines, owners, (Result(frozenset((target,)), DIRECT, True),), True, 0x4a0, around)


def calling(code, owners, others=(), **more):
    """An index in which ``step`` has the address 2 and the functions ``owners`` call it."""
    index = Fake({1: [[RUN]], 2: [[STEP]], 3: [[LEAF]], **code}, others=[*others, *owners])
    around = more.pop("around", None)
    index._sites = [call(tuple(map(index.symbols.index, owners)), around=around and tuple(map(index.symbols.index, around)), **more)]
    return index


HIDDEN, IN_LIBRARY = Symbol("hidden"), Symbol("lib::Pool::grow", "D:\\lib\\pool.cpp", 7)
TWO_NAMES = (("same", 6, {"label": "left"}), ("same", 6, {"label": "right"}))


@pytest.mark.parametrize(("owner", "reason", "kind"), [
    (None, "without_owner", "without_owner"), (HIDDEN, "without_source_line", "library"), (IN_LIBRARY, "file_not_in_store", "library"),
    (at("foreign", 9), "no_function_there", "other"), (at("Shop::sell", 8), "other_name_there", "other"),
    (at("same", 6), "ambiguous", "other"), (at("named", 7, "?named@@YAXH@Z"), "names_disagree", "other"),
    (at("`dynamic initializer for 'pool''", 9), "compiler_generated", "compiler_generated"),
], ids=("no-owner", "no-place", "file", "place", "scope", "ambiguous", "linkage", "generated"))
@pytest.mark.parametrize("lines", [(), ((BUILT, 50),), ((BUILT, 2), (BUILT, 3))], ids=("no-line", "line", "lines"))
def test_a_caller_that_the_store_lacks_keeps_the_target_open(tmp_path, owner, reason, kind, lines):
    case = with_leaf(tmp_path, *TWO_NAMES, ("named", 7, {"linkage_name": "?named@@YAXD@Z"}), ("Cart::sell", 8))
    owners = (owner,) if owner else ()
    assert case.convert(calling({5: [owners]} if owner else {}, owners, lines=lines)) == []
    (caller, targets, certainty, complete, basis), = case.unnamed
    assert caller == f"binary|bin/app {ONE[:12]}|0x4a0|{owner.name if owner else ''}"
    assert (targets, certainty, complete) == (["step"], "proven", False) and basis.startswith(DIRECT + "; ")
    assert case.states("step", "leaf") == OPEN
    assert case.counts["calls"] == {"direct": 1, f"unnamed_caller_{reason}": 1, "rows_proven_incomplete": 1}
    assert case.counts["unnamed_callers"] == {
        "functions": len(owners), "name_once_in_export": int(reason == "names_disagree"),
        "targets": {"compiler_generated": 0, "without_owner": 0, "library": 0, "other": 0, "several": 0, kind: 1}}


@pytest.mark.parametrize(("lines", "line"), [((), 0), (((BUILT, 50),), 0), (((BUILT, 4),), 4)], ids=("no-line", "line-elsewhere", "line"))
def test_a_caller_in_the_store_is_enough_without_its_line(tmp_path, lines, line):
    case = with_leaf(tmp_path)
    assert case.convert(calling({5: [[IDLE]]}, [IDLE], lines=lines)) == [("idle", line, ["step"], "proven", line > 0, DIRECT)]
    assert case.unnamed == [] and case.states("step", "leaf") == NOT_REACHED


def test_a_call_with_several_lines_of_its_caller_has_no_place(tmp_path):
    case = with_leaf(tmp_path, ("long", 6, {"end_line": 9}))
    long = at("long", 6)
    index = calling({5: [[long]]}, [long], lines=((BUILT, 7), (BUILT, 8)))
    index._sites *= 2
    assert case.convert(index) == [("long", 0, ["step"], "proven", False, DIRECT)]       # the same caller and target once
    assert case.unnamed == [] and case.states("step", "leaf") == NOT_REACHED


def test_the_linkage_name_of_a_caller_is_enough(tmp_path):
    case = with_leaf(tmp_path, ("own", 6, {"linkage_name": "?own@@YAXXZ"}))
    own = Symbol("own", linkage="?own@@YAXXZ")
    assert case.convert(calling({5: [[own], "?own@@YAXXZ"]}, [own])) == [("own", 0, ["step"], "proven", False, DIRECT)]
    assert case.unnamed == [] and case.states("step", "leaf") == NOT_REACHED


def test_a_plain_name_alone_is_not_enough(tmp_path):
    """The library has an ``init`` of its own. That nothing calls the one in the source says nothing about it."""
    case = with_leaf(tmp_path, ("init", 6))
    init = Symbol("init")
    assert case.convert(calling({5: [[init]]}, [init])) == []
    assert case.states("init", "step", "leaf") == ["not_reachable", *OPEN]
    assert case.counts["unnamed_callers"]["name_once_in_export"] == 1


@pytest.mark.parametrize(("name", "states"), [("shop::fill<int>", OPEN), ("fill", NOT_REACHED)], ids=("instance", "inner-name"))
def test_an_instance_that_the_store_may_lack_keeps_the_target_open(tmp_path, name, states):
    case = with_leaf(tmp_path, ("shop::fill", 6))
    fill = at(name, 6)
    assert case.convert(calling({5: [[fill]]}, [fill], lines=((BUILT, 6),))) == [
        ("shop::fill", 6, ["step"], "candidate", False, DIRECT + WEAK)]
    assert case.states("step", "leaf") == states
    assert [(targets, certainty) for _, targets, certainty, *_ in case.unnamed] == [(["step"], "candidate")] * (states is OPEN)


@pytest.mark.parametrize(("there", "states"), [(1, NOT_REACHED), (2, OPEN)], ids=("same-number", "more-in-binary"))
def test_a_lambda_that_the_store_may_lack_keeps_the_target_open(tmp_path, there, states):
    case = with_leaf(tmp_path, (LAMBDA, 9))
    lambdas = [at(f"run::<lambda_{name}>::operator()", 9) for name in ("aa", "bb")[:there]]
    index = calling({10 + number: [[symbol]] for number, symbol in enumerate(lambdas)}, lambdas[:1], lines=())
    assert [(caller, line, targets) for caller, line, targets, *_ in case.convert(index)] == [(LAMBDA, 0, ["step"])] * (there == 1)
    assert case.states("step", "leaf") == states


@pytest.mark.parametrize(("code", "reason"), [
    ([[IDLE, at("foreign", 9)]], "no_function_there"), ([[IDLE, HIDDEN]], "joined_code"), ([[IDLE], "?idle@@YAXXZ", "?other@@YAXXZ"], "joined_code"),
    ([[IDLE], "?other@@YAXXZ"], "joined_code"), ([[IDLE, RUN], "?idle@@YAXXZ", "?run@@YAXXZ"], ""), ([[IDLE], "?idle@@YAXXZ"], ""),
    ([[IDLE], "_idle"], ""), ([[IDLE], "_ZN4idleC1Ev", "_ZN4idleC2Ev"], ""), ([[IDLE], "??_Gidle@@UEAAPEAXI@Z", "??_Eidle@@UEAAPEAXI@Z"], ""),
], ids=("unknown", "no-place", "second-name", "other-name", "both-known", "own-name", "c-name", "constructors", "destructors"))
def test_joined_callers_that_the_store_may_lack_keep_the_target_open(tmp_path, code, reason):
    case = with_leaf(tmp_path)
    found = case.convert(calling({5: code}, code[0], lines=((BUILT, 4),)))
    assert found[-1] == ("idle", 4, ["step"], "proven", True, DIRECT)
    assert [caller for caller, *_ in found[:-1]] == ["run"] * (RUN in code[0])          # this line isn't in ``run``
    assert case.states("step", "leaf") == (OPEN if reason else ["unknown" if RUN in code[0] else "not_reachable"] * 2)
    assert [name for name in case.counts["calls"] if name.startswith("unnamed")] == ([f"unnamed_caller_{reason}"] if reason else [])


@pytest.mark.parametrize(("inner", "around", "callers", "states"), [
    (HIDDEN, (IDLE,), ["idle"], NOT_REACHED), (IDLE, (HIDDEN,), ["idle"], OPEN), (IDLE, (RUN,), ["run", "idle"], CALLED),
    (HIDDEN, (IN_LIBRARY,), [], OPEN), (IDLE, (), ["idle"], OPEN),
], ids=("library-in-ours", "ours-in-library", "ours-in-ours", "library-in-library", "body-unknown"))
def test_an_inlined_call_runs_with_the_code_around_it(tmp_path, inner, around, callers, states):
    case = with_leaf(tmp_path)
    code = {10 + number: [[symbol]] for number, symbol in enumerate(around) if symbol != RUN}
    found = case.convert(calling(code, [inner], others=around, lines=((BUILT, 4),), around=around))
    assert [(caller, targets) for caller, _, targets, *_ in found] == [(caller, ["step"]) for caller in callers]
    assert case.states("step", "leaf") == states and bool(case.unnamed) == (states is OPEN)


def test_joined_targets_of_callers_without_a_name_share_one_set(tmp_path):
    case = with_leaf(tmp_path)
    index = Fake({1: [[RUN]], 2: [[STEP, IDLE]], 5: [[HIDDEN]]})
    index._sites = [call((index.symbols.index(HIDDEN),))] * 3
    case.convert(index)
    assert [(targets, certainty) for _, targets, certainty, *_ in case.unnamed] == [(["step", "idle"], "candidate")] * 3
    assert list(case.sets) == ["0x2"] and case.states("step", "idle") == OPEN
    assert case.counts["unnamed_callers"]["targets"]["library"] == 2


def test_the_summary_tells_what_kinds_of_callers_a_target_has(tmp_path):
    case = with_leaf(tmp_path)
    index = Fake({1: [[RUN]], 2: [[STEP]], 3: [[LEAF]], 4: [[IDLE]], 5: [[HIDDEN]], 6: [[IN_LIBRARY]]})
    hidden, library = map(index.symbols.index, (HIDDEN, IN_LIBRARY))
    index._sites = [call((hidden,)), call((library,)), call((hidden,), 3), call((), 3), call((), 4)]
    case.convert(index)
    assert case.counts["unnamed_callers"] == {"functions": 2, "name_once_in_export": 0, "targets": {
        "compiler_generated": 0, "without_owner": 1, "library": 1, "other": 0, "several": 1}}


def test_a_direct_call_to_code_without_a_name_can_reach_anything(tmp_path):
    """A function that only the store lacks has a name, and is one of a library. The call is counted then."""
    case = with_leaf(tmp_path)
    index = Fake({1: [[RUN]], 6: [[], "?other@@YAXXZ"]}, [(RUN, 1, 6)])
    assert case.convert(index) == case.unnamed == [] and case.open == {} and case.pair("run", "step") == "not_reachable"
    index = Fake({1: [[RUN]], 6: [[], "?other@@YAXXZ"], 8: [[at("", 0)]]}, [(RUN, 1, target) for target in (6, 7, 8)], sha256=TWO)
    index._sites += [Site("direct", (), owners) for owners in ((), (0,))]
    assert index.symbols[0].name == "" and case.convert(index) == case.unnamed == []
    assert case.open == {"run": 2} and case.pair("run", "step") == "unknown"
    assert case.counts["calls"] == {"direct": 5, "direct_without_target": 2, "open_calls_without_caller": 2, "target_with_linkage_name_only": 1,
                                    "target_without_function": 1, "target_without_source_line": 1}


# -- pointer calls that the source analysis doesn't have ----------------------------------------------------
def through_pointer(symbol, line, targets=(), **more):
    """A program where the binary has one call through a pointer. ``more``: what else the site has."""
    index = Fake({1: [[RUN]], 2: [[STEP]], 3: [[LEAF]], 4: [[IDLE]], 5: [[HIDDEN]], 6: [[IN_LIBRARY]]})
    found = Result(frozenset(targets), SIGNATURE if targets else NO_TARGET)
    site = Site("indirect", ((BUILT, line),) if line else (), (index.symbols.index(symbol),) if symbol else (), (found,))
    index._sites = [site._replace(**{name: tuple(map(index.symbols.index, value)) for name, value in more.items()})]
    return index


@pytest.mark.parametrize("targets", [(), (2,), (9,)], ids=("no-target", "target", "unknown-target"))
@pytest.mark.parametrize("line", [1, 0, 7], ids=("line", "no-line", "line-elsewhere"))
def test_every_pointer_call_of_the_binary_leaves_an_open_call(tmp_path, line, targets):
    """The source analysis doesn't have the call, so only the binary shows that the list of calls isn't whole."""
    case = with_leaf(tmp_path)
    case.convert(Fake({1: [[RUN]], 2: [[STEP]]}, sha256=TWO))
    assert case.open == {} and case.pair("run", "step") == case.pair("run", "idle") == "not_reachable"
    assert case.states("step", "leaf", "idle") == ["not_reachable"] * 3
    case.convert(through_pointer(RUN, line, targets))
    assert case.open == {"run": 1} and case.loaded["open_calls_closed"] == 0
    assert case.pair("run", "step") == case.pair("run", "idle") == "unknown"
    assert case.pair("idle", "run") == "not_reachable"          # it calls nothing
    assert case.states("step", "leaf", "idle") == ["unknown"] * 3       # nothing takes the address of idle, but that can be missing too


def test_an_open_call_of_the_store_gets_no_second_one(tmp_path):
    case = Case(tmp_path, [("run", 1), ("step", 2)], [("run", 1, "unresolved_pointer")])
    index = Fake({1: [[RUN]], 2: [[STEP]]})
    index._sites = [index.pointer(RUN, 1, (2,), SIGNATURE)]
    case.convert(index)
    assert case.open == {} and case.pair("run", "step") == "unknown"
    index.binary_sha256, index._sites = OTHER, [index.pointer(RUN, 1, (2,), "constant pointer", True)]
    case.convert(index)
    assert case.open == {} and case.loaded["open_calls_closed"] == 1


def test_a_call_with_all_its_targets_leaves_no_open_call(tmp_path):
    """No index can say this today."""
    case = Case(tmp_path, [("run", 1), ("step", 2), ("rest", 3)])
    index = Fake({1: [[RUN]], 2: [[STEP]], 3: [[at("rest", 3)]]})
    index._sites = [index.pointer(RUN, 1, (2,), "constant pointer", True)]
    assert case.convert(index) == [("run", 1, ["step"], "proven", True, "constant pointer")]
    assert case.open == {} and case.pair("run", "rest") == "not_reachable"


def test_the_open_calls_of_a_caller_share_one_row(tmp_path):
    case = with_leaf(tmp_path)
    index = through_pointer(RUN, 1)
    index._sites = [*index._sites * 2, index._sites[0]._replace(lines=())]
    case.convert(index)
    assert case.open == {"run": 3} and case.counts["rows"] == {"open_call": 1}


@pytest.mark.parametrize(("inner", "around", "expected", "hidden"), [
    (HIDDEN, (IDLE,), {"idle": 1}, 0), (IDLE, (HIDDEN,), {"idle": 1}, 1), (IDLE, (RUN,), {"idle": 1, "run": 1}, 0),
    (HIDDEN, (IDLE, RUN), {"idle": 1, "run": 1}, 0),
], ids=("library-in-ours", "ours-in-library", "ours-in-ours", "library-in-two"))
def test_a_pointer_call_in_inlined_code_is_one_of_the_code_around_it(tmp_path, inner, around, expected, hidden):
    """The store may have no step from the function around it to the inlined code, so the call is open for both.

    A library function runs its own copy of the code, so the call doesn't need ``idle`` to run.
    """
    case = with_leaf(tmp_path)
    case.convert(through_pointer(inner, 4, around=around))
    assert case.open == expected and case.hidden == hidden
    assert {case.pair(name, "step") for name in expected} == {"unknown"}
    assert case.pair("leaf", "step") == ("unknown" if hidden else "not_reachable")


@pytest.mark.parametrize("known", [(), (("left", 9, "unresolved_pointer"),)], ids=("in-none", "in-one"))
def test_a_pointer_call_of_a_lambda_is_open_for_each_that_it_may_be(tmp_path, known):
    case = Case(tmp_path, PAIR, known)
    index = Fake({1: [[RUN]], 10: [[FIRST]], 11: [[SECOND]]})
    index._sites = [Site("indirect", ((BUILT, 9),), (index.symbols.index(FIRST),), (Result(frozenset(), NO_TARGET),))]
    case.convert(index)
    assert case.open == {name: 1 for name in ("left", "right")[len(known):]}
    assert case.pair("left", "step") == case.pair("right", "step") == "unknown"


def test_a_function_that_may_be_the_caller_gets_the_open_call(tmp_path):
    """It was recognised by its place and a part of its name only."""
    case = Case(tmp_path, [("run", 1), ("shop::Cart::step", 2)])
    index = Fake({1: [[RUN]], 2: [[at("Cart::step", 2)]]})
    index._sites = [Site("indirect", (), (index.symbols.index(at("Cart::step", 2)),), (Result(frozenset(), NO_TARGET),))]
    case.convert(index)
    assert case.open == {"shop::Cart::step": 1} and case.counts["functions_of_binary"]["matched_by_part_of_the_name"] == 1


@pytest.mark.parametrize("name", ["same", "Box::same"])
def test_a_pointer_call_is_open_for_each_function_that_the_caller_can_be(tmp_path, name):
    """Such as the instances of a template. Which one makes the call isn't known, so none of them is ruled out."""
    case = Case(tmp_path, [("run", 1), ("step", 2), *TWO_NAMES, ("other", 6), ("same", 8, {"label": "below"})])
    index = Fake({1: [[RUN]], 2: [[STEP]], 6: [[at(name, 6)]]})
    index._sites = [Site("indirect", ((BUILT, 6),), (index.symbols.index(at(name, 6)),), (Result(frozenset(), NO_TARGET),))]
    case.convert(index)
    assert case.open == {"left": 1, "right": 1} and case.hidden == 1        # or an instance that the store doesn't have
    assert [case.pair(caller, "step") for caller in ("left", "right", "other")] == ["unknown"] * 3


def test_a_pointer_call_is_open_for_the_function_with_the_linkage_name_of_the_caller(tmp_path):
    """The place differs, so it's no match. The caller can still be that function."""
    case = Case(tmp_path, [("run", 1), ("step", 2, {"linkage_name": "?step@@YAXXZ"})])
    caller = at("step", 50, "?step@@YAXXZ")
    index = Fake({1: [[RUN]], 2: [[caller]]})
    index._sites = [Site("indirect", ((BUILT, 50),), (index.symbols.index(caller),), (Result(frozenset(), NO_TARGET),))]
    assert case.convert(index) == [] and case.open == {"step": 1} and case.pair("step", "run") == "unknown"


def test_a_call_counts_once_for_a_caller_that_is_in_several_lists(tmp_path):
    case = Case(tmp_path, [("run", 1), ("step", 2, {"linkage_name": "?step@@YAXXZ"}), ("Cart::step", 3), ("made", 50)])
    caller = at("step", 50, "?step@@YAXXZ")
    index = Fake({1: [[RUN]], 2: [[caller]]})
    index._sites = [Site("indirect", (), (index.symbols.index(caller),), (Result(frozenset(), NO_TARGET),))]
    case.convert(index)
    assert case.open == {"step": 1, "Cart::step": 1, "made": 1}


@pytest.mark.parametrize("target", [None, 9], ids=("pointer", "code-without-a-name"))
@pytest.mark.parametrize("kind", LIKE)
def test_a_call_is_open_for_what_may_be_its_caller(tmp_path, kind, target):
    """The caller isn't surely one of the store, so the call counts for the whole binary too."""
    case = with_leaf(tmp_path)
    index = Fake({1: [[RUN]], 2: [[STEP]], 4: like("idle", 4)[kind]})
    owners = index.code[4].symbols
    index._sites = [call(owners, target) if target else Site("indirect", ((BUILT, 60),), owners, (Result(frozenset(), NO_TARGET),))]
    case.convert(index)
    assert case.open == {"idle": 1} and case.hidden == 1 and [case.pair(caller, "step") for caller in ("idle", "leaf")] == OPEN


def test_a_function_in_another_one_does_not_hide_that_as_the_caller(tmp_path):
    case = with_leaf(tmp_path, ("outer", 10, {"end_line": 20}), ("inner", 12, {"end_line": 13}), ("later", 21))
    caller = at("made_by_macro", 18)
    index = Fake({1: [[RUN]], 2: [[STEP]], 4: [[caller]]})
    index._sites = [Site("indirect", ((BUILT, 18),), (index.symbols.index(caller),), (Result(frozenset(), NO_TARGET),))]
    case.convert(index)
    assert case.open == {"outer": 1} and case.hidden == 1 and case.pair("outer", "step") == "unknown"


def test_a_pointer_call_without_a_caller_can_reach_anything(tmp_path):
    case = with_leaf(tmp_path)
    index = Fake({1: [[RUN]], 2: [[STEP]], 5: [[HIDDEN]]})
    index._sites = [index.pointer(HIDDEN, 50, (2,), SIGNATURE)]
    assert case.convert(index) == case.unnamed == [] and case.states("step", "leaf") == OPEN
    assert case.hidden == 1 and case.counts["rows"] == {"open_calls_without_caller": 1}
    assert case.counts["calls"] == {"indirect": 1, "left_out_caller_not_in_store": 1, "open_calls_without_caller": 1} and case.open == {}


# -- lambdas of one line ------------------------------------------------------------------------------------
FIRST, SECOND, THIRD = (at(f"run::<lambda_{digit * 4}>::operator()", 9) for digit in "abc")
PAIR = [("run", 1), ("step", 2), ("rest", 3), (LAMBDA, 9, {"label": "left"}), (LAMBDA, 9, {"label": "right"})]


@pytest.mark.parametrize(("lambdas", "calls", "expected", "unsettled"), [
    ((FIRST, SECOND), ((FIRST, 2), (SECOND, 2)), (["step"], "proven", True, DIRECT), 0),
    ((FIRST, SECOND), ((FIRST, 2), (SECOND, 3)), (["step", "rest"], "candidate", False, DIRECT + LAMBDAS), 1),
    ((FIRST, SECOND), ((FIRST, 2),), (["step"], "candidate", False, DIRECT + LAMBDAS), 1),
    ((FIRST, SECOND, THIRD), ((FIRST, 2), (SECOND, 2), (THIRD, 2)), (["step"], "candidate", False, DIRECT + LAMBDAS), 1),
    ((FIRST,), ((FIRST, 2),), (["step"], "candidate", False, DIRECT + LAMBDAS), 1),
], ids=("equal", "different", "one-without", "more-in-binary", "more-in-store"))
def test_two_lambdas_on_one_line_as_callers(tmp_path, lambdas, calls, expected, unsettled):
    case = Case(tmp_path, PAIR)
    code = {1: [[RUN]], 2: [[STEP]], 3: [[at("rest", 3)]], **{10 + number: [[symbol]] for number, symbol in enumerate(lambdas)}}
    found = case.convert(Fake(code, [(caller, 9, target) for caller, target in calls]))
    targets, *rest = expected
    by_caller = {caller: {target for name, _, some, *_ in found if name == caller for target in some} for caller in ("left", "right")}
    assert by_caller == {"left": set(targets), "right": set(targets)}
    assert {(line, *more) for _, line, _, *more in found} == {(9, *rest)}
    assert case.counts["lambda_groups"] == {"several_lambdas": 1, "not_settled": unsettled}
    assert len(case.unnamed) == (3 if len(lambdas) == 3 else 0)


@pytest.mark.parametrize(("called", "certainty"), [((10, 11), "proven"), ((10,), "candidate")], ids=("both", "one"))
def test_two_lambdas_on_one_line_as_targets(tmp_path, called, certainty):
    case = Case(tmp_path, PAIR)
    found = case.convert(Fake({1: [[RUN]], 10: [[FIRST]], 11: [[SECOND]]}, [(RUN, 1, target) for target in called]))
    assert [(caller, targets, sure) for caller, _, targets, sure, *_ in found] == [("run", ["left", "right"], certainty)]


def test_lambdas_with_columns_are_joined_exactly(tmp_path):
    functions = [*PAIR[:3], (LAMBDA, 9, {"label": "left", "column": 5}), (LAMBDA, 9, {"label": "right", "column": 30})]
    case = Case(tmp_path, functions)
    late, early = FIRST._replace(column=30), SECOND._replace(column=5)
    index = Fake({1: [[RUN]], 2: [[STEP]], 3: [[at("rest", 3)]], 10: [[late]], 11: [[early]]}, [(late, 9, 2), (early, 9, 3)])
    assert case.convert(index) == [("left", 9, ["rest"], "proven", True, DIRECT), ("right", 9, ["step"], "proven", True, DIRECT)]
    assert case.counts["lambda_groups"] == {"several_lambdas": 0, "not_settled": 0}


@pytest.mark.parametrize("columns", [(7, 32), (5, 32), (5, 5), (5, 0)], ids=("other-places", "one-fits", "same", "one-unknown"))
def test_columns_that_do_not_fit_leave_the_lambdas_in_a_group(tmp_path, columns):
    """The export may give the place of a lambda's body, and the debug data that of its bracket."""
    case = Case(tmp_path, [*PAIR[:3], *((LAMBDA, 9, {"label": label, "column": column})
                                        for label, column in zip(("left", "right"), (5, 30), strict=True))])
    first, second = (symbol._replace(column=column) for symbol, column in zip((FIRST, SECOND), columns, strict=True))
    index = Fake({1: [[RUN]], 2: [[STEP]], 3: [[at("rest", 3)]], 10: [[first]], 11: [[second]]}, [(first, 9, 2), (second, 9, 2)])
    assert case.convert(index) == [(name, 9, ["step"], "proven", True, DIRECT) for name in ("left", "right")]
    assert case.counts["lambda_groups"] == {"several_lambdas": 1, "not_settled": 0}


@pytest.mark.parametrize(("lambdas", "references", "expected"), [
    ((FIRST, SECOND), (0, 0), ["left", "right"]), ((FIRST, SECOND), (0, 1), []), ((FIRST, SECOND, THIRD), (0, 0, 0), []), ((), (), []),
], ids=("equal", "different", "unequal-counts", "none-in-binary"))
def test_known_callers_of_lambdas_on_one_line(tmp_path, lambdas, references, expected):
    case = Case(tmp_path, PAIR)
    code = {1: [[RUN]], 2: [[STEP]], 3: [[at("rest", 3)]], **{10 + number: [[symbol]] for number, symbol in enumerate(lambdas)}}
    index = Fake(code)
    users = [index.symbols.index(RUN), index.symbols.index(STEP)]
    index._callers = [Callers(10 + number, (users[which],), (), 0, 0, "all references") for number, which in enumerate(references)]
    case.convert(index)
    assert [(row["kind"], row["function"]) for row in case.others] == [("no_other_callers", name) for name in expected]


# -- what a later schema can say ----------------------------------------------------------------------------
@pytest.mark.parametrize(("basis", "proven", "closes"), [("constant pointer", True, True), (SIGNATURE, False, False)],
                         ids=("proven", "signature"))
def test_a_closed_call_is_complete_only_if_every_target_has_a_key(tmp_path, basis, proven, closes):
    case = Case(tmp_path, [("run", 1), ("step", 2)], [("run", 1, "unresolved_pointer")])
    index = Fake({1: [[RUN]], 2: [[STEP]], 3: [[at("foreign", 7)]]})
    index._sites = [index.pointer(RUN, 1, (2, 3), basis, proven)]
    assert case.convert(index) == [("run", 1, ["step"], "candidate", False, basis)]
    assert case.loaded["open_calls_closed"] == 0
    index.binary_sha256, index._sites = OTHER, [index.pointer(RUN, 1, (2,), basis, proven)]
    assert case.convert(index) == [("run", 1, ["step"], "proven" if proven else "candidate", closes, basis)]
    assert case.loaded["open_calls_closed"] == closes


@pytest.mark.parametrize("another", [
    Site("direct", ((BUILT, 1),), (0,), (Result(frozenset((2,)), DIRECT, True),), True),
    Site("indirect", ((BUILT, 1),), (), (), False), Site("indirect", (), (0,), (), False),
], ids=("direct", "without-owner", "without-line"))
def test_a_closed_call_is_not_complete_if_its_line_may_have_another(tmp_path, another):
    case = Case(tmp_path, [("run", 1), ("step", 2)], [("run", 1, "unresolved_pointer")])
    index = Fake({1: [[RUN]], 2: [[STEP]]})
    index._sites = [index.pointer(RUN, 1, (2,), "constant pointer", True), another]
    assert {complete for *_, complete, _ in case.convert(index)} == {False}
    assert case.loaded["open_calls_closed"] == 0


def test_calls_with_the_same_targets_share_one_set(tmp_path):
    case = Case(tmp_path, [("run", 1), ("step", 2), ("rest", 3)])
    index = Fake({1: [[RUN]], 2: [[STEP]], 3: [[at("rest", 3)]]})
    index._sites = [index.pointer(caller, line, (2, 3), SIGNATURE) for caller, line in ((RUN, 1), (STEP, 2))]
    index._sites.append(index.pointer(at("rest", 3), 3, (1, 2), SIGNATURE))
    assert [(caller, targets) for caller, _, targets, *_ in case.convert(index)] == [
        ("run", ["step", "rest"]), ("step", ["step", "rest"]), ("rest", ["run", "step"])]
    assert case.counts["rows"] == {"call_targets": 3, "open_call": 3, "target_set": 1}


def test_known_callers_count_those_without_a_key(tmp_path):
    case = Case(tmp_path, [("run", 1), ("step", 2)])
    index = Fake({1: [[RUN]], 2: [[STEP]], 3: [[at("foreign", 7)]]})
    users = tuple(sorted(index.symbols.index(symbol) for symbol in (RUN, at("foreign", 7))))
    index._callers = [Callers(2, users, None, 1, 4, "all references")]
    case.convert(index)
    assert case.others == [{"kind": "no_other_callers", "function": "step", "references": [key("run", 1)], "inlined_at": None,
                            "without_key": 2, "image_gaps": 4, "basis": "all references"}]


# -- functions that aren't there ----------------------------------------------------------------------------
GONE = at("gone", 4)
WITH_GONE = [("run", 1), ("step", 2), ("gone", 4)]


def test_a_function_without_a_body_is_only_counted(tmp_path):
    case = Case(tmp_path, [*WITH_GONE, ("copied", 5)], [("gone", 4, "unresolved_pointer")], ["gone"])
    assert case.convert(Fake({1: [[RUN]], 2: [[STEP]]}, others=[at("copied", 5)])) == [] and case.others == []
    assert case.counts["functions_without_a_body_here"] == {"only_inlined_copies": 1, "not_matched": 1}
    assert (case.loaded["open_calls_closed"], case.loaded["gaps_lifted"]) == (0, 0)


@pytest.mark.parametrize(("inlined_at", "keys", "calls"), [
    ((), [], [("gone", 4, [], "proven", True, "linker map")]), ((RUN,), [key("run", 1)], []), (None, None, []),
], ids=("no-copy", "copy", "unknown"))
def test_a_proven_absence_gives_empty_rows(tmp_path, inlined_at, keys, calls):
    """A copy has the calls of the function in it, so nothing is known about them then."""
    case = Case(tmp_path, WITH_GONE, [("gone", 4, "unresolved_pointer")], ["gone"])
    assert case.convert(Fake({1: [[RUN]], 2: [[STEP]]}, others=[GONE]).gone(GONE, inlined_at=inlined_at)) == calls
    assert case.others == [
        {"kind": "no_other_callers", "function": "gone", "references": [], "inlined_at": keys, "without_key": 0, "image_gaps": 0,
         "basis": "linker map"},
        {"kind": "not_in_binary", "function": "gone", "inlined_at": keys, "basis": "linker map"}]
    assert case.loaded["open_calls_closed"] == 0        # a call without any target stays open


def test_a_function_with_code_is_not_absent(tmp_path):
    case = Case(tmp_path, WITH_GONE)
    case.convert(Fake({1: [[RUN]], 2: [[STEP]], 4: [[GONE]]}).gone(GONE))
    assert case.others == [] and case.counts["calls"]["known_absent_without_certain_function"] == 1


@pytest.mark.parametrize(("absent", "expected"), [((FIRST, SECOND), ["left", "left", "right", "right"]), ((FIRST,), [])],
                         ids=("both", "one"))
def test_absence_of_lambdas_on_one_line(tmp_path, absent, expected):
    case = Case(tmp_path, PAIR)
    code = {10: [[SECOND]]} if len(absent) == 1 else {}
    case.convert(Fake({1: [[RUN]], **code}, others=[FIRST, SECOND]).gone(*absent))
    assert [row["function"] for row in case.others] == expected


def test_a_call_closes_and_a_gap_lifts_only_with_every_binary(tmp_path):
    """One binary has the function, and in the other one it provably isn't."""
    case = Case(tmp_path, WITH_GONE, [("gone", 4, "unresolved_pointer")], ["gone"])
    here = Fake({1: [[RUN]], 2: [[STEP]], 4: [[GONE]]})
    here._sites = [here.pointer(GONE, 4, (2,), "constant pointer", True)]
    here._callers = [Callers(4, (here.symbols.index(RUN),), (), 0, 0, "all references")]
    case.convert(here)
    case.convert(Fake({1: [[RUN]]}, others=[GONE], sha256=TWO).gone(GONE))
    case.convert(Fake({1: [[RUN]]}, sha256=OTHER))
    one, proven, silent = (tmp_path / f"evidence{number}.jsonl" for number in (1, 2, 3))

    def closed(evidence, binaries):
        loaded = case.load(evidence, binaries)
        return loaded["open_calls_closed"], loaded["gaps_lifted"]

    assert closed([one], [ONE]) == closed([one, proven], [ONE, TWO]) == (1, 1)
    assert closed([one], [ONE, TWO]) == closed([one, silent], [ONE, OTHER]) == (0, 0)


# -- the reader of the tool's export ------------------------------------------------------------------------
TABLES = {
    "address_use": "image_id,site,target,kind", "body_range": "body_id,start,end", "call_inline": "image_id,site,instance_id", "call_line": "image_id,site,line_id",
    "call_signature": "image_id,site,evidence_id", "call_site": "image_id,site,kind,target,resolution,target_proof,target_reason,import_id",
    "candidate_record": "image_id,site,target,kind",
    "debug_signature": "evidence_id,kind,instance_id,class_name,member,return_type,parameters,variadic,class_type_id,receiver_adjustment",
    "definition": "id,source_id,line,col", "external_candidate": "image_id,site,import_id", "gap": "id,family,code", "image": "id,sha256",
    "import_slot": "image_id,evidence_id,name,slot",
    "instance": "id,definition_id,body_id,start,kind,end,parent_id", "line_span": "id,source_id,line",
    "name": "definition_id,kind,spelling", "source": "id,path", "thunk": "image_id,start,target,kind,slot",
    "transfer": "image_id,site,kind,target,resolution", "transfer_body": "image_id,site,role,body_id",
    "virtual_import": "set_id,pure_virtual", "virtual_option": "set_id,target_image_id,target,receiver_offset",
    "virtual_set": "set_id,image_id,identity,byte_offset,adjustment,enclosing,missing_table",
    "virtual_source": "image_id,site,type_evidence_id,set_id,shared", "virtual_unresolved": "set_id,reason,receiver_offset"}
FAMILIES = ["symbols", "lines", "inline", "transfers", "call", "indirect_call", "address_taken", "vtable", "vtable_slot", "class_base",
            "function_type", "thunk"]


class Export:
    """A small export in the tool's schema 3, with the columns that the reader uses."""

    def __init__(self, folder, tables=TABLES, **manifest):
        self.folder = folder / "index"
        self.folder.mkdir()
        (self.folder / "manifest.json").write_text(json.dumps({
            "schema_version": 3, "version": "1.0", "commit": "c1", "mode": "audit", "finished": True, "families": FAMILIES,
            "complete": False, "gaps": 0,
            "inputs": [{"id": "image-1", "sha256": ONE, "debug_sha256": TWO}], **manifest}), encoding="utf-8")
        self.db = sqlite3.connect(self.folder / "index.sqlite", isolation_level=None)
        self.db.execute("PRAGMA user_version=3")
        self.db.execute("PRAGMA synchronous=OFF")
        for name, columns in tables.items():
            self.db.execute(f"CREATE TABLE {name}({columns})")
        self.add("image", "image-1", ONE)
        self.add("source", "file", BUILT)

    def add(self, table, *values):
        values = tuple(f"{value.at:016x}" if isinstance(value, Address) else value for value in values)
        self.db.execute(f"INSERT INTO {table} VALUES ({','.join('?' * len(values))})", values)

    def stub(self, start, target, kind="incremental", slot=None):
        self.add("thunk", "image-1", Address(start), target and Address(target), kind, slot)

    def function(self, start, name, line, kind="standalone", signature=None):
        number = f"{kind}:{name}"
        self.add("definition", number, "file", line, None)
        self.add("name", number, "original", name)
        self.add("instance", number, number, f"body:{name}", Address(start), kind, Address(start + 8), None)
        if signature:
            self.add("debug_signature", f"type:{name}", "function", number, None, 0, "int", signature, 0, None, None)

    def call(self, site, caller, line, target=None, inside=None, signature=None, pointer=None, proof=None, reason=None, transfer=None):
        where = "image-1", Address(site)
        pointer = target is None if pointer is None else pointer
        self.add("call_site", *where, "indirect" if pointer else "direct", target and Address(target), "", proof, reason, None)
        self.add("transfer", *where, transfer or ("indirect_call" if pointer else "direct_call"), None, None)
        self.add("transfer_body", *where, "caller", f"body:{caller}")
        self.add("line_span", f"line:{site}", "file", line)
        self.add("call_line", *where, f"line:{site}")
        if inside:
            self.add("call_inline", *where, f"inline:{inside}")
        if signature:
            self.add("debug_signature", f"site:{site}", "site", None, None, 0, "int", signature, 0, None, None)
            self.add("call_signature", *where, f"site:{site}")

    def body(self, name, start, public=None):
        """Code that no function of the debug data has."""
        self.add("body_range", f"body:{name}", Address(start), Address(start + 8))
        if public:
            self.add("name", f"public:{public}", "linkage", public)
            self.add("instance", f"public:{public}", f"public:{public}", None, Address(start), "public", None, None)

    def jump(self, site, callers, kind, target=None, inside=(), resolution="direct"):
        """A jump in the code of these functions to an address, which is in the code of the functions ``inside``."""
        where = "image-1", Address(site)
        self.add("transfer", *where, kind, target and Address(target), resolution)
        for role, names in (("caller", callers), ("target", inside)):
            for name in names:
                self.add("transfer_body", *where, role, f"body:{name}")

    def candidate(self, site, target, kind):
        self.add("candidate_record", "image-1", Address(site), target and Address(target), kind)

    def virtual_set(self, number, *targets, adjustment=0, missing=0):
        self.add("virtual_set", number, "image-1", "Shape", 16, adjustment, "", missing)
        for target in targets:
            self.add("virtual_option", number, "image-1", Address(target), 0)

    def receiver(self, site, number, place=0, member=1, owner="tpi:7", shared=1):
        """The call uses this virtual set for an object at ``place`` in the class ``owner``."""
        self.add("debug_signature", f"object:{site}:{number}", "site", None, "Shape", member, None, None, 0, owner, place)
        self.add("virtual_source", "image-1", Address(site), f"object:{site}:{number}", number, shared)


class Address:
    def __init__(self, value):
        self.at = value


@pytest.fixture
def export(tmp_path):
    built = Export(tmp_path)
    yield built
    built.db.close()


def results(export):
    return read(export)[0]


def read(export):
    """The targets of each call by basis, and what the index says that it doesn't know. No call through a pointer is ever complete."""
    with PeelfIndex(export.folder) as index:
        sites = list(index.sites())
        assert not any(site.complete for site in sites if site.kind != "direct")
        return [{result.basis: set(result.targets) for result in site.results} for site in sites], index.gaps()


def test_the_command_writes_what_the_loader_reads(tmp_path, export, capsys):
    case = Case(tmp_path, [("run", 1), ("step", 2), ("hook", 3), ("gone", 4)], [("run", 1, "unresolved_pointer")])
    for start, name, line in ((0x10, "run", 1), (0x20, "step", 2), (0x30, "hook", 3)):
        export.function(start, name, line, signature="[]")
    export.stub(0x90, 0x30)
    export.add("address_use", "image-1", Address(0x21), Address(0x90), "code")
    export.call(0x11, "run", 1, signature="[]")
    export.call(0x22, "step", 2, target=0x90)
    output = tmp_path / "evidence.jsonl"
    arguments = ["binary-evidence", "--index", str(export.folder), "--store", str(case.store), "--windows-paths", "--output", str(output)]
    assert main(arguments) == 0
    assert json.loads(capsys.readouterr().out)["rows"] == {"call_targets": 2}
    assert case.read(output) == [("run", 1, ["hook"], "candidate", False, SIGNATURE), ("step", 2, ["hook"], "proven", True, DIRECT)]
    assert case.others == [] and case.loaded["open_calls_closed"] == 0
    assert (case.header["tool"], case.header["symbols_sha256"]) == ("peelf-index", TWO)
    assert main(arguments) != 0     # it doesn't replace a file


def test_a_call_in_inlined_code_belongs_to_the_inlined_function(tmp_path, export):
    case = Case(tmp_path, [("run", 1), ("step", 2), ("small", 3)])
    export.function(0x10, "run", 1)
    export.function(0x20, "step", 2)
    export.function(0x12, "small", 3, "inline")
    export.function(0x14, "foreign", 7, "inline")
    export.call(0x13, "run", 3, target=0x20, inside="small")
    export.call(0x15, "run", 1, target=0x20, inside="foreign")
    with PeelfIndex(export.folder) as index:
        assert case.convert(index) == [("run", 0, ["step"], "proven", False, DIRECT), ("small", 3, ["step"], "proven", True, DIRECT)]
    assert case.unnamed == []


def test_calls_have_an_address_and_a_linker_stub_is_no_caller(export):
    export.function(0x10, "run", 1)
    export.function(0x12, "small", 3, "inline")
    export.function(0x20, "step", 2)
    export.stub(0x90, 0x20)
    export.call(0x11, "run", 1, target=0x90)
    export.call(0x13, "run", 3, target=0x20, inside="small")
    export.call(0x90, "nobody", 1, target=0x20)
    export.call(0x99, "nobody", 1, target=0x20)
    with PeelfIndex(export.folder) as index:
        run, small = (next(number for number, symbol in enumerate(index.symbols) if symbol.name == name) for name in ("run", "small"))
        assert [(site.address, site.owners, site.around) for site in index.sites()] == [
            (0x11, (run,), None), (0x13, (small,), (run,)), (0x99, (), None)]


def test_signature_candidates_are_functions_of_the_type_whose_address_is_used(export):
    for start, name, signature in ((0x10, "run", "[]"), (0x20, "same", "[]"), (0x30, "unused", "[]"), (0x40, "other", '["int"]')):
        export.function(start, name, start, signature=signature)
    for target in (0x20, 0x40):
        export.add("address_use", "image-1", Address(0x11), Address(target), "code")
    for kind in ("exception_table", "frame_address"):       # neither uses the address of the function
        export.add("address_use", "image-1", Address(0x11), Address(0x30), kind)
    export.call(0x12, "run", 1, signature="[]")
    assert results(export) == [{SIGNATURE: {0x20}}]


def test_sets_that_differ_only_in_the_place_of_the_object_stay_apart(export):
    export.function(0x10, "run", 1)
    export.virtual_set(1, 0x100, adjustment=0)
    export.virtual_set(2, 0x200, adjustment=8)
    export.call(0x11, "run", 1)
    export.receiver(0x11, 1, place=0)
    export.call(0x12, "run", 2)
    export.receiver(0x12, 2, place=8)
    found, gaps = read(export)
    assert found == [{VIRTUAL: {0x100}}, {VIRTUAL: {0x200}}]
    assert gaps["calls_with_unplaced_object"] == 0


@pytest.mark.parametrize(("place", "member", "owner", "adjustment", "known"), [
    (0, 1, "tpi:7", 0, True), (None, 1, "tpi:7", 0, False), (None, 1, None, 0, False), (None, None, "die:7", 0, False),
    (None, 1, "die:7", 0, True), (None, 1, "die:7", 8, False), (None, 0, None, 0, True), (8, 1, "tpi:7", 0, False), (0, 1, "tpi:7", None, False),
    (None, 1, "tpi:7", None, False),
], ids=("zero", "null", "no-class", "no-member", "dwarf", "dwarf-elsewhere", "pointer-argument", "other-place", "null-in-set", "null-in-both"))
def test_an_unknown_place_of_the_object_is_not_zero(export, place, member, owner, adjustment, known):
    export.function(0x10, "run", 1)
    export.virtual_set(1, 0x100, adjustment=adjustment)
    export.call(0x11, "run", 1)
    export.receiver(0x11, 1, place, member, owner)
    export.candidate(0x11, 0x300, "virtual_slot")
    export.candidate(0x11, 0x400, "data_slot")
    found, gaps = read(export)
    assert found == [{STORED: {0x400}, **({VIRTUAL: {0x100, 0x300}} if known else {})}]
    assert gaps["calls_with_unplaced_object"] == (not known)


@pytest.mark.parametrize("shared", [0, 1, None])
def test_an_unknown_place_leaves_the_targets_of_the_known_ones(tmp_path, export, shared):
    """The source analysis doesn't have the call at all, so without these targets a pair would have nothing to go by."""
    case = Case(tmp_path, [("run", 1), ("step", 2), ("rest", 3)])
    for start, name, line in ((0x10, "run", 1), (0x20, "step", 2), (0x30, "rest", 3)):
        export.function(start, name, line)
    export.virtual_set(1, 0x20, adjustment=0)
    export.virtual_set(2, 0x30, adjustment=8)
    export.call(0x11, "run", 1)
    export.receiver(0x11, 1, 0, shared=shared)
    export.receiver(0x11, 2, None, shared=shared)
    for target in (0x20, 0x30):
        export.candidate(0x11, target, "virtual_slot")      # those of both sets, and nothing says which is whose
    found, gaps = read(export)
    assert found == [{VIRTUAL_LACKING: {0x20}}] and gaps["calls_with_unplaced_object"] == 1
    with PeelfIndex(export.folder) as index:
        assert case.convert(index) == [("run", 1, ["step"], "candidate", False, VIRTUAL_LACKING)]
    assert case.open == {"run": 1} and case.pair("run", "step") == case.pair("run", "rest") == "unknown"


def test_virtual_targets_without_a_known_place_are_not_used(export):
    export.function(0x10, "run", 1)
    export.virtual_set(1, 0x100, adjustment=8)
    export.call(0x11, "run", 1)
    export.receiver(0x11, 1, None)
    export.call(0x12, "run", 2)
    export.candidate(0x12, 0x300, "virtual_slot")       # without a set, nobody knows for which object
    found, gaps = read(export)
    assert found == [{NO_TARGET: set()}, {NO_TARGET: set()}]
    assert gaps["calls_with_unplaced_object"] == 2


@pytest.mark.parametrize(("member", "lacking"), [(1, True), (None, True), (0, False)], ids=("method", "not-known", "plain-function"))
def test_a_type_without_a_set_is_a_lack(export, member, lacking):
    """The call has two types of object, and the index looked up only one of them."""
    export.function(0x10, "run", 1)
    export.virtual_set(1, 0x100)
    export.call(0x11, "run", 1)
    export.receiver(0x11, 1)
    export.add("call_signature", "image-1", Address(0x11), "object:17:1")
    export.call(0x12, "run", 2)
    export.receiver(0x12, 1)
    export.add("call_signature", "image-1", Address(0x12), "object:18:1")
    export.add("debug_signature", "other", "site", None, "Other", member, None, None, 0, "tpi:9", None)
    export.add("call_signature", "image-1", Address(0x12), "other")
    found, gaps = read(export)
    assert found == [{VIRTUAL: {0x100}}, {VIRTUAL_LACKING if lacking else VIRTUAL: {0x100}}]
    assert gaps["calls_with_a_type_without_a_set"] == lacking and gaps["calls_with_unplaced_object"] == 0


def test_a_set_that_is_not_shared_gives_only_the_targets_of_this_call(export):
    export.function(0x10, "run", 1)
    export.virtual_set(1, 0x100, 0x200)
    for site, shared in ((0x11, 1), (0x12, 0)):
        export.call(site, "run", 1)
        export.receiver(site, 1, shared=shared)
    export.candidate(0x12, 0x200, "virtual_slot")
    assert results(export) == [{VIRTUAL: {0x100, 0x200}}, {VIRTUAL: {0x200}}]


@pytest.mark.parametrize(("reason", "counted"), [("subobject_not_identified",) * 2, ("slot_not_recorded",) * 2, ("new_reason", "unknown")])
def test_a_class_without_an_identified_table_is_a_lack(export, reason, counted):
    export.function(0x10, "run", 1)
    export.virtual_set(1, 0x100)
    export.add("virtual_unresolved", 1, reason, None)
    export.call(0x11, "run", 1, reason="receiver_set_incomplete")
    export.receiver(0x11, 1)
    found, gaps = read(export)
    assert found == [{VIRTUAL_LACKING: {0x100}}]
    assert gaps["virtual_targets_missing"] == {counted: 1}


@pytest.mark.parametrize("missing", [1, None])
def test_a_set_without_a_table_or_with_foreign_targets_is_a_lack(export, missing):
    export.function(0x10, "run", 1)
    export.virtual_set(1, 0x100, missing=missing)
    for number, table, *values in ((2, "virtual_import", 0), (3, "virtual_option", "image-2", Address(0x300), 0), (4, "virtual_import", 1)):
        export.virtual_set(number, 0x100, adjustment=number)
        export.add(table, number, *values)
    for number, place in ((1, 0), (2, 2), (3, 3), (4, 4)):
        export.call(0x10 + number, "run", 1)
        export.receiver(0x10 + number, number, place)
    found, gaps = read(export)
    assert found == [{VIRTUAL_LACKING: {0x100}}] * 3 + [{VIRTUAL: {0x100}}]
    assert gaps["virtual_targets_missing"] == {"in_another_binary": 1}


def test_each_kind_of_candidate_has_its_own_basis(export):
    export.function(0x10, "run", 1)
    export.call(0x11, "run", 1)
    for target, kind in enumerate(("relocation", "parameter", "field", "field_writer", "new_kind", "frame_address"), 0x100):
        export.candidate(0x11, target, kind)
    export.candidate(0x11, None, "global")
    export.add("external_candidate", "image-1", Address(0x11), "import1")
    found, gaps = read(export)
    assert found == [{STORED: {0x100}, FOLLOWED: {0x101, 0x102}, WRITER: {0x103}, UNKNOWN_KIND: {0x104}}]
    assert gaps["candidates_of_unknown_kind"] == 1 and gaps["candidates_without_code"] == 2
    assert gaps["pointer_targets_in_other_binaries"] == 1


@pytest.mark.parametrize(("proof", "reason", "basis", "proven"), [
    ("address_operand", None, ADDRESS, True), ("address_operand", "incoming_paths_incomplete", SINGLE, False),
    ("readonly_table", None, SINGLE, False), ("new_proof", None, SINGLE, False), (None, None, SINGLE, False)])
def test_a_single_target_of_a_pointer_is_never_the_only_one(tmp_path, export, proof, reason, basis, proven):
    case = Case(tmp_path, [("run", 1), ("step", 2), ("hook", 3), ("same", 4)], [("run", 1, "unresolved_pointer")])
    for start, name, line in ((0x10, "run", 1), (0x20, "step", 2), (0x30, "hook", 3), (0x40, "same", 4)):
        export.function(start, name, line, signature="[]" if name == "same" else None)
    export.call(0x11, "run", 1, target=0x20, signature="[]", pointer=True, proof=proof, reason=reason)
    export.candidate(0x11, 0x30, "global")
    export.add("address_use", "image-1", Address(0x12), Address(0x40), "lea")
    with PeelfIndex(export.folder) as index:
        rows = case.convert(index)
    assert ("run", 1, ["step"], "proven" if proven else "candidate", False, basis) in rows
    assert ("run", 1, ["hook"], "candidate", False, FOLLOWED) in rows and ("run", 1, ["same"], "candidate", False, SIGNATURE) in rows
    assert case.loaded["open_calls_closed"] == 0


def test_an_exact_address_as_the_only_target_closes_nothing(tmp_path, export):
    case = Case(tmp_path, [("run", 1), ("step", 2), ("rest", 3)], [("run", 1, "unresolved_pointer")])
    for start, name, line in ((0x10, "run", 1), (0x20, "step", 2), (0x30, "rest", 3)):
        export.function(start, name, line)
    export.call(0x11, "run", 1, target=0x20, pointer=True, proof="address_operand")
    with PeelfIndex(export.folder) as index:
        assert case.convert(index) == [("run", 1, ["step"], "proven", False, ADDRESS)]
    assert case.loaded["open_calls_closed"] == 0 and case.loaded["binaries_of_build"] == [ONE]
    assert case.pair("run", "rest") == "unknown"


def test_the_address_in_an_import_slot_is_not_proven(export):
    """Another binary can fill the slot when the program is loaded."""
    export.function(0x10, "run", 1)
    export.call(0x11, "run", 1, target=0x20, pointer=True, proof="import_binding")
    export.db.execute("UPDATE call_site SET kind='import'")
    export.call(0x12, "run", 2, target=0x20, pointer=True, proof="import_binding")
    export.db.execute("UPDATE call_site SET resolution='import_slot' WHERE kind<>'import'")
    with PeelfIndex(export.folder) as index:
        assert [site.results for site in index.sites()] == [(Result(frozenset((0x20,)), SINGLE, False),)] * 2


def test_a_list_that_the_index_calls_complete_stays_open(tmp_path, export):
    case = Case(tmp_path, [("run", 1), ("step", 2)], [("run", 1, "unresolved_pointer")])
    export.function(0x10, "run", 1)
    export.function(0x20, "step", 2)
    export.virtual_set(1, 0x20)
    export.call(0x11, "run", 1, proof="receiver_tables")
    export.receiver(0x11, 1)
    with PeelfIndex(export.folder) as index:
        assert case.convert(index) == [("run", 1, ["step"], "candidate", False, VIRTUAL)]
    assert case.counts["index"]["settled_calls_kept_open"] == 1 and case.loaded["open_calls_closed"] == 0


def test_a_direct_call_to_a_stub_with_a_virtual_jump_stays_open(export):
    export.function(0x10, "run", 1)
    export.virtual_set(1, 0x100)
    export.call(0x11, "run", 1, pointer=False, proof="receiver_tables")
    export.receiver(0x11, 1)
    export.call(0x12, "run", 1, pointer=False, reason="operand_value_not_identified")
    with PeelfIndex(export.folder) as index:
        assert [(site.kind, len(site.results)) for site in index.sites()] == [("indirect", 1), ("direct", 0)]


def test_gaps_of_the_index_are_carried_over(tmp_path):
    """An export that finished with gaps can be used. The gaps and all reasons are in the summary."""
    export = Export(tmp_path, gaps=3)
    for number, code in enumerate(("no_table", "no_table", "undecoded")):
        export.add("gap", f"gap{number}", "vtable", code)
    export.function(0x10, "run", 1)
    for site, reason in enumerate(("global_writes_incomplete", "new_reason", None), 0x11):
        export.call(site, "run", 1, reason=reason)
    found, gaps = read(export)
    export.db.close()
    assert found == [{NO_TARGET: set()}] * 3
    assert (gaps["schema"], gaps["complete"]) == (3, False)
    assert gaps["gaps"] == {"vtable:no_table": 2, "vtable:undecoded": 1}
    assert gaps["open_calls"] == {"global_writes_incomplete": 1, "unknown": 2}


@pytest.mark.parametrize(("name", "targets"), [("?step@@YAXXZ", ["step"]), ("other", []), ("", [])], ids=("store", "library", "number"))
def test_an_imported_function_can_be_one_of_the_store(tmp_path, export, name, targets):
    """The build can have several binaries, and the source analysis may not know who calls whom between them."""
    case = with_leaf(tmp_path)
    export.function(0x10, "run", 1)
    export.add("import_slot", "image-1", "slot", name, "s1")
    export.call(0x11, "run", 1)
    export.db.execute("UPDATE call_site SET kind='import', import_id='slot'")
    with PeelfIndex(export.folder) as index:
        assert [targets for _, _, targets, *_ in case.convert(index)] == [targets] * bool(targets)
    assert case.open == ({} if name else {"run": 1}) and case.hidden == 0
    assert case.pair("run", "leaf") == ("unknown" if targets or not name else "not_reachable")
    assert case.counts["calls"].get("import_without_name", 0) == (not name)


@pytest.mark.parametrize(("name", "targets"), [("?step@@YAXXZ", ["step"]), ("other", []), ("", [])], ids=("store", "library", "number"))
@pytest.mark.parametrize("jump", [False, True], ids=("call", "jump"))
def test_a_stub_of_an_import_is_like_the_import(tmp_path, export, name, targets, jump):
    """The code calls or jumps to a stub that jumps to the imported function. Without a name that can be any function."""
    case = with_leaf(tmp_path)
    export.function(0x10, "run", 1)
    export.add("import_slot", "image-1", "slot", name, "s1")
    export.stub(0x90, None, "standard", "s1")
    if jump:
        export.jump(0x11, ["run"], "unknown_jump", 0x90, [], "unowned")
    else:
        export.call(0x11, "run", 1, target=0x90)
    with PeelfIndex(export.folder) as index:
        assert [targets for _, _, targets, *_ in case.convert(index)] == [targets] * bool(targets)
    assert case.why_open == (set() if name else {("run", JUMP_IMPORT if jump else ONLY_HERE)}) and case.hidden == 0
    assert case.pair("run", "leaf") == ("unknown" if targets or not name else "not_reachable")


def test_a_direct_call_to_a_guard_function_can_reach_anything(export):
    """It gets the real target in a register, and the source doesn't show such a call."""
    export.function(0x10, "run", 1)
    export.function(0x20, "_guard_dispatch_icall_nop", 7)
    export.call(0x11, "run", 1, target=0x20)
    with PeelfIndex(export.folder) as index:
        assert [(site.kind, site.results) for site in index.sites()] == [("indirect", (Result(frozenset(), NO_TARGET),))]


def test_a_guard_function_is_no_target(export):
    export.function(0x10, "run", 1)
    export.function(0x20, "_guard_dispatch_icall_nop", 7)
    export.function(0x30, "step", 2)
    export.virtual_set(1, 0x20, 0x30)
    export.call(0x11, "run", 1)
    export.receiver(0x11, 1)
    for target in (0x20, 0x30):
        export.candidate(0x11, target, "data_slot")
    export.call(0x12, "run", 1, target=0x20, pointer=True, proof="address_operand")
    assert results(export) == [{VIRTUAL: {0x30}, STORED: {0x30}}, {NO_TARGET: set()}]


@pytest.mark.parametrize(("manifest", "problem"), [
    ({"schema_version": 2}, "schema 2"), ({"mode": "functions"}, "mode functions"), ({"finished": False}, "didn't finish"),
    ({"families": FAMILIES[1:]}, "no symbols"), ({"inputs": []}, "one binary"), ({"gaps": None}, "how many gaps"),
    ({"gaps": 5}, "0 gaps and its manifest 5"), ({"inputs": [{"id": "image-1", "sha256": TWO}]}, "another binary"),
], ids=("schema", "mode", "unfinished", "family", "binaries", "gaps", "lost-gaps", "other-binary"))
def test_other_exports_are_refused(tmp_path, manifest, problem):
    export = Export(tmp_path, **manifest)
    export.db.close()
    with pytest.raises(ValueError, match=problem):
        PeelfIndex(export.folder)


@pytest.mark.parametrize(("table", "column"), [("debug_signature", "receiver_adjustment"), ("virtual_set", "adjustment")])
def test_an_early_build_of_the_schema_is_refused(tmp_path, table, column):
    export = Export(tmp_path, {**TABLES, table: ",".join(name for name in TABLES[table].split(",") if name != column)})
    export.db.close()
    with pytest.raises(ValueError, match=f"no {table}.{column}, so it's from an early build"):
        PeelfIndex(export.folder)


def refuse(export, problem):
    with pytest.raises(ValueError, match=problem), PeelfIndex(export.folder) as index:
        list(index.sites())


@pytest.mark.parametrize(("change", "problem"), [
    ("DROP TABLE thunk", "no table thunk"), ("PRAGMA user_version=2", "schema 2"),
    ("INSERT INTO image VALUES ('image-2','')", "several binaries"),
    ("INSERT INTO call_site(image_id,site) VALUES ('image-2','1')", "calls of another binary"),
    ("INSERT INTO virtual_source(site,set_id) VALUES ('1',9)", "set 9, which isn't there"),
    ("INSERT INTO thunk(start,target,kind) VALUES ('90','10','standard'),('90','20','standard')", "two stubs at 90"),
], ids=("table", "version", "images", "foreign-call", "unknown-set", "stubs"))
def test_an_index_that_does_not_fit_is_refused(export, change, problem):
    export.db.execute(change)
    refuse(export, problem)


@pytest.mark.parametrize("second", [1, 2])
def test_the_same_virtual_set_twice_is_refused(export, second):
    export.virtual_set(1, 0x100, adjustment=8)
    export.virtual_set(second, 0x200, adjustment=0 if second == 1 else 8)
    refuse(export, "virtual set 1 twice")


def test_a_call_twice_or_of_an_unknown_kind_is_refused(export):
    export.function(0x10, "run", 1)
    export.call(0x11, "run", 1, transfer="new_call")
    refuse(export, "is a new_call")
    export.db.execute("UPDATE transfer SET kind='indirect_call'")
    export.add("call_site", "image-1", Address(0x11), "indirect", None, "", None, None, None)
    refuse(export, "two calls")


def test_parts_of_an_index_are_refused(export):
    export.db.close()
    (export.folder / "index.sqlite").rename(export.folder / "shard-0.sqlite")
    refuse(export, "only parts of one")


# -- jumps that the index doesn't list as calls ---------------------------------------------------------------
def with_jumps(tmp_path, export):
    """The source has ``run``, ``step``, ``leaf`` and ``small``, and no calls between them. Each has 8 bytes of code from 0x10 on."""
    case = Case(tmp_path, [("run", 1), ("step", 2), ("leaf", 3), ("small", 4)])
    for start, name, line in ((0x10, "run", 1), (0x20, "step", 2), (0x30, "leaf", 3)):
        export.function(start, name, line)
    return case


def convert(case, export):
    with PeelfIndex(export.folder) as index:
        return case.convert(index)


@pytest.mark.parametrize("kind", ["conditional_jump", "unknown_jump"])
@pytest.mark.parametrize(("target", "basis", "counted"), [
    (0x20, JUMP_START, "to_function_start"), (0x24, JUMP_INTO, "into_function")], ids=("start", "middle"))
def test_a_jump_into_another_function_is_a_possible_call(tmp_path, export, kind, target, basis, counted):
    case = with_jumps(tmp_path, export)
    export.jump(0x11, ["run"], kind, target, ["step"], "other_body_interior")
    assert convert(case, export) == [("run", 0, ["step"], "candidate", False, basis)]
    assert case.open == {} and case.counts["index"]["jumps"] == {counted: 1}
    assert case.pair("run", "step") == "unknown" and case.pair("run", "leaf") == "not_reachable"
    assert {name.rpartition(": ")[2]: counts for name, counts in case.loaded["by_source"].items()} == {basis: {"edges_added": 1}}


def test_a_jump_to_code_that_functions_share_can_reach_each(tmp_path, export):
    case = with_jumps(tmp_path, export)
    export.add("instance", "folded", "standalone:leaf", "body:step", Address(0x20), "standalone", Address(0x28), None)
    export.jump(0x11, ["run"], "conditional_jump", 0x24, ["step"])
    assert convert(case, export) == [("run", 0, ["step", "leaf"], "candidate", False, JUMP_INTO + SHARED)]


def fragment(export, owner):
    """Another part of a function, far from the rest."""
    export.add("instance", "part", "standalone:step", "body:part", Address(0x80), "fragment", Address(0x88), owner)
    export.body("part", 0x80)


@pytest.mark.parametrize("target", [0x80, 0x84])
def test_a_jump_to_another_part_of_the_function_is_no_call(tmp_path, export, target):
    case = with_jumps(tmp_path, export)
    fragment(export, "standalone:step")
    export.jump(0x21, ["step"], "conditional_jump", target, ["part"])
    export.jump(0x81, ["part"], "unknown_jump", 0x24, ["step"])
    assert convert(case, export) == [] and case.open == {} and case.counts["index"]["jumps"] == {}


def test_a_jump_to_another_function_in_the_same_code_is_a_possible_call(tmp_path, export):
    case = with_jumps(tmp_path, export)
    fragment(export, "standalone:step")
    export.add("instance", "within", "standalone:leaf", "body:step", Address(0x24), "standalone", Address(0x28), None)
    export.jump(0x81, ["part"], "conditional_jump", 0x24, ["step"])
    export.jump(0x82, ["part"], "conditional_jump", 0x20, ["step"])
    assert ("step", 0, ["leaf"], "candidate", False, JUMP_START) in convert(case, export)
    assert case.counts["index"]["jumps"]["to_function_start"] == 1


def test_code_that_unknown_code_shares_can_jump_into_its_own_function(tmp_path, export):
    """The jump stays in ``step``, but for the other code, whose function nobody knows, it leads into another function."""
    case = with_jumps(tmp_path, export)
    fragment(export, "standalone:step")
    export.body("nameless", 0x7c)
    export.jump(0x81, ["part", "nameless"], "conditional_jump", 0x24, ["step"])
    convert(case, export)
    assert case.counts["index"]["jumps"] == {"into_function": 1}


@pytest.mark.parametrize("kind", ["conditional_jump", "unknown_jump", "intra_body_jump"])
@pytest.mark.parametrize(("target", "basis"), [(0x20, JUMP_START), (0x24, JUMP_INTO)], ids=("start", "middle"))
def test_a_jump_to_code_that_its_function_shares_can_reach_the_others(tmp_path, export, kind, target, basis):
    """The code of ``run`` goes on into that of ``step``. A jump there runs both."""
    case = with_jumps(tmp_path, export)
    export.jump(0x11, ["run"], kind, target, ["run", "step"])
    assert convert(case, export) == [("run", 0, ["step"], "candidate", False, basis)] and case.open == {}
    assert case.pair("run", "step") == "unknown" and case.pair("run", "leaf") == "not_reachable"


@pytest.mark.parametrize("kind", ["conditional_jump", "unknown_jump", "intra_body_jump"])
def test_a_jump_out_of_code_that_functions_share_is_one_of_each(tmp_path, export, kind):
    case = with_jumps(tmp_path, export)
    export.jump(0x21, ["run", "step"], kind, 0x24, ["step"])
    export.jump(0x22, ["run", "step"], kind, 0x26, ["run", "step"])         # stays in both
    assert ("run", 0, ["step"], "candidate", False, JUMP_INTO) in convert(case, export)
    assert case.open == {} and case.counts["index"]["jumps"] == {"into_function": 1}


@pytest.mark.parametrize("kind", ["conditional_jump", "unknown_jump", "intra_body_jump"])
def test_a_jump_to_code_that_its_function_shares_with_unknown_code_is_an_open_call(tmp_path, export, kind):
    case = with_jumps(tmp_path, export)
    export.body("nameless", 0x12)
    export.jump(0x11, ["run"], kind, 0x14, ["run", "nameless"])
    assert convert(case, export) == [] and case.why_open == {("run", JUMP_NAMELESS)} and case.pair("run", "leaf") == "unknown"


@pytest.mark.parametrize("kind", ["conditional_jump", "unknown_jump", "intra_body_jump"])
@pytest.mark.parametrize(("site", "target", "state"), [
    (0x12, 0x10, "unknown"), (0x12, 0x14, "not_reachable"), (0x15, 0x10, "not_reachable")], ids=("start", "middle", "not-inlined"))
def test_a_jump_of_an_inlined_copy_to_the_start_of_the_function_around_it_is_a_possible_call(tmp_path, export, kind, site, target, state):
    case = with_jumps(tmp_path, export)
    export.function(0x5000, "small", 4, "inline")
    export.db.execute("UPDATE instance SET body_id=NULL,start=?,end=?,parent_id='standalone:run' WHERE kind='inline'",
                      (f"{0x11:016x}", f"{0x14:016x}"))
    export.jump(site, ["run"], kind, target, ["run"])
    convert(case, export)
    assert case.pair("small", "run") == state and case.pair("small", "leaf") == "not_reachable" and case.open == {}
    assert case.counts["index"]["jumps"] == ({"to_function_start": 1} if state == "unknown" else {})


@pytest.mark.parametrize("both", [False, True], ids=("part", "part-and-target"))
def test_a_jump_of_shared_code_to_the_start_of_one_of_its_functions_is_a_call_of_the_other(tmp_path, export, both):
    case = with_jumps(tmp_path, export)
    fragment(export, "standalone:step")
    export.add("instance", "part2", "standalone:leaf", "body:part", Address(0x80), "fragment", Address(0x88), "standalone:leaf")
    if both:
        export.add("instance", "part3", "standalone:leaf", "body:step", Address(0x20), "fragment", Address(0x28), "standalone:leaf")
    export.jump(0x81, ["part"], "conditional_jump", 0x20, ["step"] if both else ["part", "step"])
    assert ("leaf", 0, ["step"], "candidate", False, JUMP_START) in convert(case, export) and case.open == {}
    assert case.pair("leaf", "step") == "unknown" and case.pair("run", "step") == "not_reachable"


@pytest.mark.parametrize("line", [1, 7], ids=("line", "line-elsewhere"))
def test_a_call_into_another_function_is_a_possible_call_of_that_too(tmp_path, export, line):
    """``leaf`` starts in the code of ``step``. Only the call to ``leaf`` is certain."""
    case = with_jumps(tmp_path, export)
    export.add("instance", "within", "standalone:leaf", "body:step", Address(0x24), "standalone", Address(0x28), None)
    export.call(0x11, "run", line, target=0x24)
    export.add("transfer_body", "image-1", Address(0x11), "target", "body:step")
    found = [(targets, certainty, basis) for caller, _, targets, certainty, _, basis in convert(case, export) if caller == "run"]
    assert sorted(found) == [(["leaf"], "proven", DIRECT), (["step"], "candidate", JUMP_INTO)] and case.open == {}
    assert case.pair("run", "step") == "unknown" and case.counts["index"]["jumps"] == {"call_into_function": 1}


@pytest.mark.parametrize("targets", [(0x24, 0x20), (0x20, 0x24)], ids=("leaf-first", "step-first"))
def test_a_possible_call_does_not_hide_a_certain_one_to_the_same_function(tmp_path, export, targets):
    """``leaf`` starts in the code of ``step``, so a call to one may also be one of the other. Here ``run`` calls both."""
    case = with_jumps(tmp_path, export)
    export.add("instance", "within", "standalone:leaf", "body:step", Address(0x24), "standalone", Address(0x28), None)
    for site, target in enumerate(targets * 2, 0x11):
        export.call(site, "run", 7, target=target)
        export.add("transfer_body", "image-1", Address(site), "target", "body:step")
    found = [(targets, certainty, basis) for caller, _, targets, certainty, _, basis in convert(case, export) if caller == "run"]
    assert sorted(found) == [(["leaf"], "candidate", JUMP_INTO), (["leaf"], "proven", DIRECT),
                             (["step"], "candidate", JUMP_INTO), (["step"], "proven", DIRECT)]
    assert case.pair("run", "step") == case.pair("run", "leaf") == "reachable"
    # The second time, the same calls add nothing to the counts, and in the store only the certain ones count.
    calls = case.counts["calls"]
    assert [calls[name] for name in ("direct_without_place", "jump_rows")] == [2, 2]
    assert {name.rpartition(": ")[2]: counts for name, counts in case.loaded["by_source"].items()} == {
        DIRECT: {"edges_added": 2}}


def test_a_call_to_code_that_unknown_code_shares_is_an_open_call_too(tmp_path, export):
    case = with_jumps(tmp_path, export)
    export.add("instance", "orphan", "standalone:step", "body:step", Address(0x20), "fragment", Address(0x28), None)
    export.stub(0x90, 0x30)
    export.body("stub", 0x90)
    for site, line, target, body in ((0x11, 1, 0x20, "step"), (0x21, 2, 0x90, "stub")):
        export.call(site, "run" if line == 1 else "step", line, target=target)
        export.add("transfer_body", "image-1", Address(site), "target", f"body:{body}")
    assert ("run", 1, ["step"], "proven", True, DIRECT) in convert(case, export)
    assert ("run", JUMP_NAMELESS) in case.why_open and case.counts["index"]["jumps"] == {"call_to_code_without_a_function": 1}


def test_an_open_call_of_code_that_unknown_code_shares_counts_for_that_too(tmp_path, export):
    """Else the call would need ``run`` to run."""
    case = with_jumps(tmp_path, export)
    export.body("nameless", 0x12)
    export.jump(0x14, ["run", "nameless"], "dispatch", resolution="register")
    export.call(0x15, "run", 1)
    export.add("transfer_body", "image-1", Address(0x15), "caller", "body:nameless")
    convert(case, export)
    assert case.open == {"run": 2} and case.hidden == 2 and case.states("step") == ["unknown"]
    assert case.pair("step", "leaf") == "unknown"


def test_inlined_code_in_a_part_of_a_function_is_found(tmp_path, export):
    case = with_jumps(tmp_path, export)
    fragment(export, "standalone:step")
    export.function(0x40, "small", 4, "inline")
    export.db.execute("UPDATE instance SET body_id=NULL,start=?,end=?,parent_id='standalone:step' WHERE id='inline:small'",
                      (f"{0x80:016x}", f"{0x84:016x}"))
    export.jump(0x81, ["part"], "dispatch", resolution="register")
    assert convert(case, export) == [] and case.why_open == {("small", JUMP_REGISTER), ("step", JUMP_REGISTER)}


def test_a_part_of_a_function_belongs_to_its_owner(tmp_path, export):
    case = with_jumps(tmp_path, export)
    fragment(export, "standalone:step")
    export.jump(0x11, ["run"], "conditional_jump", 0x80, ["part"])
    export.jump(0x81, ["part"], "conditional_jump", 0x30, ["leaf"])
    assert convert(case, export) == [("run", 0, ["step"], "candidate", False, JUMP_INTO),
                                     ("step", 0, ["leaf"], "candidate", False, JUMP_START)]
    assert case.open == {}


def test_a_part_without_a_known_owner_is_an_open_call(tmp_path, export):
    case = with_jumps(tmp_path, export)
    fragment(export, None)
    export.jump(0x11, ["run"], "conditional_jump", 0x80, ["part"])
    assert convert(case, export) == [] and case.why_open == {("run", JUMP_NAMELESS)}


@pytest.mark.parametrize("target", [0x80, 0x84])
def test_code_with_a_known_and_an_unknown_owner_is_a_target_and_an_open_call(tmp_path, export, target):
    case = with_jumps(tmp_path, export)
    fragment(export, "standalone:step")
    export.add("instance", "orphan", "standalone:step", "body:part", Address(0x80), "fragment", Address(0x88), None)
    export.jump(0x11, ["run"], "conditional_jump", target, ["part"])
    export.jump(0x81, ["part"], "dispatch", resolution="register")
    assert convert(case, export) == [("run", 0, ["step"], "candidate", False, JUMP_INTO)]
    assert case.why_open == {("run", JUMP_NAMELESS), ("step", JUMP_REGISTER)} and case.hidden == 1
    assert case.pair("run", "leaf") == case.pair("leaf", "run") == "unknown"


@pytest.mark.parametrize("taken", [(), [("idle", "leaf")]], ids=("not-taken", "address-taken"))
@pytest.mark.parametrize("way", ["none", "pointer", "register", "outside", "nameless-jump", "nameless-call"])
def test_an_open_call_of_a_library_function_can_reach_anything(tmp_path, export, way, taken):
    """``run`` calls a function that the store doesn't have, and nobody knows where that goes on to."""
    case = Case(tmp_path, [("run", 1), ("step", 2), ("leaf", 3), ("idle", 4)], taken=taken)
    export.add("source", "library", "D:\\lib\\pool.cpp")
    for start, name, line in ((0x10, "run", 1), (0x20, "step", 2), (0x30, "leaf", 3), (0x40, "lib", 7)):
        export.function(start, name, line)
    export.db.execute("UPDATE definition SET source_id='library' WHERE id='standalone:lib'")
    export.body("nameless", 0x70)
    export.call(0x11, "run", 1, target=0x40)
    if way == "pointer":
        export.call(0x41, "lib", 7)
    elif way == "register":
        export.jump(0x41, ["lib"], "dispatch", resolution="register")
    elif way == "outside":
        export.jump(0x41, ["lib"], "unknown_jump", 0x99, [], "unowned")
    elif way == "nameless-jump":
        export.jump(0x41, ["lib"], "unknown_jump", 0x70, ["nameless"])
    elif way == "nameless-call":
        export.call(0x41, "lib", 7, target=0x70)
    if way.startswith("nameless"):
        export.jump(0x71, ["nameless"], "dispatch", resolution="register")
    assert convert(case, export) == [] and case.open == {}
    if way == "none":
        assert case.hidden == 0 and case.pair("run", "leaf") == "not_reachable" and case.states("step") == ["not_reachable"]
        return
    assert case.hidden == (2 if way.startswith("nameless") else 1)
    assert case.pair("run", "leaf") == case.pair("step", "leaf") == "unknown" and case.states("step", "leaf") == OPEN


def test_a_call_of_a_library_function_reaches_its_target(tmp_path, export):
    case = with_jumps(tmp_path, export)
    export.function(0x40, "lib", 70)
    export.call(0x11, "run", 1, target=0x40)
    export.call(0x41, "lib", 70, target=0x30)
    assert convert(case, export) == [] and case.hidden == 0
    assert case.pair("run", "leaf") == "unknown" and case.states("leaf", "step") == ["unknown", "not_reachable"]


def test_code_with_only_a_public_name_can_be_jumped_to_and_can_jump(tmp_path, export):
    """The name can be that of a function of the store, whether the code jumps or is jumped to."""
    case = with_jumps(tmp_path, export)
    export.body("public", 0x50, "?small@@YAXXZ")
    export.jump(0x11, ["run"], "conditional_jump", 0x54, ["public"])
    export.jump(0x51, ["public"], "conditional_jump", 0x30, ["leaf"])
    export.jump(0x52, ["public"], "dispatch", resolution="register")
    assert convert(case, export) == [("run", 0, ["small"], "candidate", False, JUMP_INTO + UNSURE)]
    assert case.why_open == {("small", JUMP_REGISTER)} and case.hidden == 1
    assert [(caller.split("|")[-1], targets) for caller, targets, *_ in case.unnamed] == [("?small@@YAXXZ", ["leaf"])]
    assert case.pair("run", "small") == case.pair("small", "step") == case.pair("run", "leaf") == "unknown"


def test_a_public_name_that_the_export_has_is_that_function(tmp_path, export):
    case = Case(tmp_path, [("run", 1), ("small", 4, {"linkage_name": "?small@@YAXXZ"})])
    export.function(0x10, "run", 1)
    export.body("public", 0x50, "?small@@YAXXZ")
    export.call(0x51, "public", 4)
    export.call(0x52, "public", 4, target=0x10)
    assert ("small", 4, ["run"], "proven", False, DIRECT) in convert(case, export)
    assert case.open == {"small": 1} and case.counts["functions_without_a_body_here"] == {"only_inlined_copies": 0, "not_matched": 0}


@pytest.mark.parametrize(("kind", "resolution", "target", "inside", "basis", "counted"), [
    ("conditional_jump", "direct", 0x99, [], JUMP_OUTSIDE, "outside_known_code"),
    ("unknown_jump", "unowned", 0x99, [], JUMP_OUTSIDE, "outside_known_code"),
    ("conditional_jump", "direct", 0x74, ["nameless"], JUMP_NAMELESS, "to_code_without_a_function"),
    ("unknown_jump", "below_image_base", None, [], JUMP_UNKNOWN, "without_target"),
    ("dispatch", "register", None, [], JUMP_REGISTER, "through_register_or_table"),
    ("dispatch", "indexed_memory", None, [], JUMP_REGISTER, "through_register_or_table"),
    ("unknown", "unclassified", None, [], JUMP_UNREAD, "not_read"),
    ("unknown", None, None, [], JUMP_UNREAD, "not_read"),
], ids=("outside", "unowned", "nameless", "no-target", "register", "table", "undecoded", "null"))
def test_a_jump_to_anywhere_is_an_open_call(tmp_path, export, kind, resolution, target, inside, basis, counted):
    case = with_jumps(tmp_path, export)
    export.body("nameless", 0x70)
    export.jump(0x11, ["run"], kind, target, inside, resolution)
    assert convert(case, export) == [] and case.why_open == {("run", basis)} and case.unnamed == []
    assert case.counts["index"]["jumps"] == {counted: 1} and case.loaded["open_calls_added_by_basis"] == {basis: 1}
    assert case.pair("run", "leaf") == "unknown" and case.pair("step", "leaf") == "not_reachable"


def test_each_kind_of_open_call_is_counted(tmp_path, export):
    case = with_jumps(tmp_path, export)
    export.call(0x11, "run", 1)
    for site in (0x12, 0x13):
        export.jump(site, ["run"], "dispatch", resolution="register")
    export.jump(0x21, ["step"], "unknown_jump", resolution="target_overflow")
    convert(case, export)
    assert case.loaded["open_calls_added_by_basis"] == {ONLY_HERE: 1, JUMP_REGISTER: 2, JUMP_UNKNOWN: 1}
    assert case.open == {"run": 3, "step": 1}


@pytest.mark.parametrize(("kind", "resolution", "target", "inside"), [
    ("conditional_jump", "direct", 0x14, ["run"]), ("intra_body_jump", "direct", 0x14, ["run"]), ("return", None, None, []),
    ("unknown", "system", None, [])], ids=("own-code", "own-jump", "return", "trap"))
def test_what_stays_in_the_function_is_no_open_call(tmp_path, export, kind, resolution, target, inside):
    case = with_jumps(tmp_path, export)
    export.jump(0x11, ["run"], kind, target, inside, resolution)
    assert convert(case, export) == [] and case.open == {} and case.counts["index"]["jumps"] == {}


def test_a_jump_to_a_linker_stub_leads_to_the_function_behind_it(tmp_path, export):
    case = with_jumps(tmp_path, export)
    for start, slot, name in ((0x90, "s1", "?small@@YAXXZ"), (0x98, "s2", "other"), (0xa0, "s3", "")):
        export.add("import_slot", "image-1", slot, name, slot)
        export.stub(start, None, "standard", slot)
    export.stub(0xb0, 0x20, "jump_candidate")
    export.stub(0xc0, None, "jump_candidate")
    for start in (0x90, 0xb0, 0xc0):
        export.jump(start, [], "unknown_jump", 0x20 if start == 0xb0 else None, ["step"] if start == 0xb0 else [], "unowned")
    for site, target in ((0x11, 0x90), (0x12, 0x98), (0x13, 0xa0), (0x14, 0xb0)):
        export.jump(site, ["run"], "unknown_jump", target, [], "unowned")
    assert convert(case, export) == [("run", 0, ["small"], "candidate", False, JUMP_START + UNSURE),
                                     ("run", 0, ["step"], "candidate", False, JUMP_START)]
    assert case.why_open == {("run", JUMP_IMPORT)} and case.open == {"run": 1}
    assert case.unnamed == []       # The jumps of the stubs aren't callers of their own.
    assert case.counts["index"]["jumps"] == {
        "to_function_start": 1, "to_import_without_a_name": 1, "to_imported_function": 2, "without_caller": 1, "without_target": 1}
    export.jump(0x15, ["run"], "unknown_jump", 0xc0, [], "unowned")
    (tmp_path / "evidence1.jsonl").unlink()
    convert(case, export)
    assert case.why_open == {("run", JUMP_IMPORT), ("run", JUMP_OUTSIDE)}


def test_a_jump_of_unknown_code_keeps_its_target_open(tmp_path, export):
    case = with_jumps(tmp_path, export)
    export.body("nameless", 0x70)
    export.jump(0x71, ["nameless"], "conditional_jump", 0x24, ["step"])
    export.jump(0x99, [], "unknown_jump", 0x30, ["leaf"], "unowned")
    assert convert(case, export) == [] and case.open == {}
    assert sorted(targets for _, targets, *_ in case.unnamed) == [["leaf"], ["step"]]
    assert case.pair("run", "step") == case.pair("run", "leaf") == "unknown" and case.pair("run", "small") == "not_reachable"


def test_a_jump_in_inlined_code_belongs_to_the_inlined_functions(tmp_path, export):
    """The index lists the inlined functions of a place only for calls, so all copies around it count."""
    case = with_jumps(tmp_path, export)
    export.function(0x40, "small", 4, "inline")
    export.function(0x40, "tiny", 5, "inline")
    export.db.execute("UPDATE instance SET body_id=NULL,start=?,end=?,parent_id='standalone:run' WHERE id='inline:small'",
                      (f"{0x12:016x}", f"{0x15:016x}"))
    export.db.execute("UPDATE instance SET body_id=NULL,start=?,end=?,parent_id='inline:small' WHERE id='inline:tiny'",
                      (f"{0x13:016x}", f"{0x15:016x}"))
    export.jump(0x12, ["run"], "dispatch", resolution="register")
    export.jump(0x13, ["run"], "conditional_jump", 0x20, ["step"])
    export.jump(0x15, ["run"], "conditional_jump", 0x30, ["leaf"])
    assert convert(case, export) == [("small", 0, ["step"], "candidate", False, JUMP_START),
                                     ("run", 0, ["step"], "candidate", False, JUMP_START),
                                     ("run", 0, ["leaf"], "candidate", False, JUMP_START)]
    assert case.why_open == {("small", JUMP_REGISTER), ("run", JUMP_REGISTER)}


@pytest.mark.parametrize("kind", ["unknown_jump", "conditional_jump", "dispatch", "unknown"])
def test_a_jump_in_the_list_of_calls_is_read_as_a_jump(tmp_path, export, kind):
    case = with_jumps(tmp_path, export)
    export.call(0x11, "run", 1, transfer=kind)
    convert(case, export)
    assert case.open == {"run": 1} and case.pair("run", "leaf") == "unknown"


def test_a_jump_to_code_that_nothing_names_is_an_open_call(tmp_path):
    case = Case(tmp_path, [("run", 1), ("step", 2)])
    index = Fake({1: [[RUN]], 8: [[at("", 0)]]})
    run = (index.symbols.index(RUN),)
    index._sites = [Site("jump", (), run, (Result(frozenset((8,)), JUMP_INTO),)), Site("jump", (), run, (Result(frozenset(), JUMP_REGISTER),))]
    assert case.convert(index) == [] and case.why_open == {("run", ONLY_HERE), ("run", JUMP_REGISTER)}


def test_code_of_several_functions_needs_a_name_for_each(tmp_path):
    case = Case(tmp_path, [("run", 1), ("step", 2), ("leaf", 3)])
    index = Fake({1: [[RUN]], 2: [[STEP, at("", 0)]]}, [(RUN, 1, 2)])
    assert [targets for _, _, targets, *_ in case.convert(index)] == [["step"]]
    assert case.open == {"run": 1} and case.pair("run", "leaf") == "unknown"


@pytest.mark.parametrize("jump", [True, False])
def test_a_jump_through_a_register_can_be_the_open_call_of_the_source(tmp_path, jump):
    """It has no line, so nothing says that the one call which the binary has at the line is all of them."""
    case = Case(tmp_path, [("run", 1), ("step", 2)], [("run", 1, "unresolved_pointer")])
    index = Fake({1: [[RUN]], 2: [[STEP]]})
    index._sites = [index.pointer(RUN, 1, [2], ADDRESS, True)]
    if jump:
        index._sites.append(Site("jump", (), (index.symbols.index(RUN),), (Result(frozenset(), JUMP_REGISTER),)))
    assert case.convert(index) == [("run", 1, ["step"], "proven", not jump, ADDRESS)]


def test_a_jump_beside_a_sure_call_leaves_the_call_proven(tmp_path, export):
    case = with_jumps(tmp_path, export)
    export.jump(0x11, ["run"], "conditional_jump", 0x20, ["step"])
    export.call(0x12, "run", 1, target=0x20)
    assert ("run", 1, ["step"], "proven", True, DIRECT) in convert(case, export)
    assert case.counts["calls"].items() >= {"direct": 1, "jump": 1, "jump_rows": 1}.items()


def test_a_jump_to_a_guard_function_can_reach_anything(tmp_path, export):
    case = with_jumps(tmp_path, export)
    export.function(0x60, "_guard_dispatch_icall_nop", 7)
    export.jump(0x11, ["run"], "conditional_jump", 0x60, ["_guard_dispatch_icall_nop"])
    assert convert(case, export) == [] and case.why_open == {("run", JUMP_REGISTER)}


@pytest.mark.parametrize("kind", ["new_jump", None])
def test_a_jump_of_an_unknown_kind_is_refused(export, kind):
    export.function(0x10, "run", 1)
    export.jump(0x11, ["run"], kind)
    refuse(export, f"is a {kind}, which this version doesn't know")


def test_no_table_is_read_again_for_each_jump(tmp_path, export):
    """An export has a million copies of functions, so reading them all for one jump takes about half a second."""
    case = with_jumps(tmp_path, export)
    for name, on in (("instance(body_id)", "body_id"), ("instance(parent_id)", "parent_id")):
        export.db.execute(f"CREATE INDEX by_{on} ON {name} WHERE {on} IS NOT NULL")
    for table, key in (("instance", "id"), ("body_range", "body_id"), ("transfer_body", "image_id,site,role,body_id")):
        export.db.execute(f"CREATE UNIQUE INDEX key_{table} ON {table}({key})")
    export.jump(0x11, ["run"], "conditional_jump", 0x24, ["step"])
    export.jump(0x12, ["run"], "unknown_jump", 0x30, ["leaf"])
    asked = Counter()

    class Watched:
        def __init__(self, db):
            self.db = db

        def execute(self, query, values=()):
            asked[query] += 1
            return self.db.execute(query, values)

        def close(self):
            self.db.close()

    with PeelfIndex(export.folder) as index:
        index._db = Watched(index._db)
        assert [site.kind for site in index.sites()].count("jump") == 2
        for query in [query for query, times in asked.items() if times > 1]:
            plan = index._db.db.execute(f"EXPLAIN QUERY PLAN {query}", ("",) * query.count("?")).fetchall()
            assert not [step for *_, step in plan if step.startswith("SCAN") and step != "SCAN inside"], query


def test_no_list_of_all_functions_is_read_again_for_each_call(tmp_path, export):
    """An export has a hundred thousand functions and a million calls."""
    with_jumps(tmp_path, export)
    export.add("instance", "within", "standalone:leaf", "body:step", Address(0x24), "standalone", Address(0x28), None)
    export.stub(0x90, 0x30)
    for site, target, body in ((0x11, 0x20, "step"), (0x12, 0x24, "step"), (0x13, 0x26, "step"), (0x14, 0x90, "leaf")):
        export.call(site, "run", 1, target=target)
        export.add("transfer_body", "image-1", Address(site), "target", f"body:{body}")
    export.call(0x15, "run", 1)
    export.jump(0x16, ["run"], "conditional_jump", 0x24, ["step"])
    export.jump(0x17, ["run"], "unknown_jump", 0x30, ["leaf"])
    read = Counter()

    class Watched(dict):
        def __init__(self, name, items):
            super().__init__(items)
            self.name = name

        def __iter__(self):
            read[self.name] += 1
            return super().__iter__()

        def keys(self):
            return KeysView(self)

        def values(self):
            return ValuesView(self)

        def items(self):
            return ItemsView(self)

    with PeelfIndex(export.folder) as index:
        for name, value in list(vars(index).items()):
            if type(value) is dict:
                setattr(index, name, Watched(name, value))
        assert Counter(site.kind for site in index.sites()) == {"direct": 4, "indirect": 1, "jump": 6}
    assert not read


def test_the_instances_of_a_template_are_not_compared_with_each_other(tmp_path, monkeypatch):
    """A program has thousands of instances at one line, so work for each pair of them takes minutes."""
    count = 400
    names = [f"box<t{at}>::get" for at in range(count)]
    # The store has the first half under the same name. The names of the others differ from all that it has.
    built = [name if at < count // 2 else f"box<u{at}>::get" for at, name in enumerate(names)]
    case = Case(tmp_path, [("run", 1), *((name, 100) for name in names)])
    code = {0x10: [[Symbol("run", BUILT, 1)]], **{0x100 + at: [[Symbol(name, BUILT, 100)]] for at, name in enumerate(built)}}
    looked = Counter()
    for name in ("_scope", "_last", "_same_end", "_short"):
        def counted(*args, name=name, original=getattr(binary_index, name)):
            looked[name] += 1
            return original(*args)
        monkeypatch.setattr(binary_index, name, counted)
    case.convert(Fake(code, [(Symbol("run", BUILT, 1), at + 1, 0x100 + at) for at in range(count)]))
    found = [(set(targets), certainty) for _, _, targets, certainty, *_ in case.calls]
    assert len(found) == count // 2 + 1 and (set(names), "candidate") in found
    assert all(({name}, "proven") in found for name in names[:count // 2])
    assert looked and max(looked.values()) < 40 * count


# -- random programs --------------------------------------------------------------------------------------------
class Machine:
    """Random code: functions that share, overlap and jump into each other, some of it without a name.

    ``calls`` has what each function can run besides itself, worked out from the addresses. A jump inside code that several
    functions share is left out: the reader takes it as one that stays in each of them.
    """

    ANY = "code that nobody knows"

    def __init__(self, folder, random):
        folder.mkdir()
        self.random, self.export, self.bodies, self.parts = random, Export(folder), {}, Counter()
        self.functions = {name: 0x100 * number for number, name in enumerate(("run", "step", "leaf", "idle", "lib"), 1)}
        self.calls = {name: set() for name in (*self.functions, "small", None)}
        for line, (name, start) in enumerate(self.functions.items(), 1):
            self.export.function(start, name, 70 if name == "lib" else line)
            self.bodies[name] = start, {name}
        for number in range(random.randrange(4)):
            near = random.choice([0x1000 + 0x100 * number, random.choice(list(self.functions.values())) - 8])
            self.part(f"part{number}", near, random.sample(list(self.functions), random.randint(1, 3)) + [None] * (random.random() < .1))
        if random.random() < .3:
            self.part("step", self.bodies["step"][0], ["idle"])
        self.around = random.choice(list(self.functions))
        self.export.function(0x5000, "small", 5, "inline")
        self.export.db.execute("UPDATE instance SET body_id=NULL,start=?,end=?,parent_id=? WHERE kind='inline'", (
            *(f"{self.functions[self.around] + at:016x}" for at in (4, 8)), f"standalone:{self.around}"))
        for body, (start, _) in self.bodies.items():
            self.export.add("body_range", f"body:{body}", Address(start), Address(start + 16))
        for site in {self.address() for _ in range(random.randint(1, 5))}:
            self.transfer(site)

    def part(self, body, start, owners):
        self.bodies.setdefault(body, (start, set()))[1].update(owners)
        for owner in owners:
            self.parts[body] += 1
            self.export.add("instance", f"{body} {self.parts[body]}", f"standalone:{owner or 'run'}", f"body:{body}", Address(start),
                            "fragment", Address(start + 16), owner and f"standalone:{owner}")

    def address(self):
        return self.random.choice(list(self.bodies.values()))[0] + self.random.choice((0, 0, 3, 5, 9, 12))

    def at(self, address):
        return [body for body, (start, _) in self.bodies.items() if start <= address < start + 16]

    def transfer(self, site):
        random, kind = self.random, self.random.choice(("direct_call", "conditional_jump", "unknown_jump"))
        target = 0x9000 if random.random() < .05 else self.address()
        callers, inside = self.at(site), self.at(target)
        inlined = self.around in callers and 4 <= site - self.functions[self.around] < 8
        if kind != "direct_call" and set(callers) & set(inside) and random.random() < .5:
            kind = "intra_body_jump"
        self.export.jump(site, callers, kind, target, inside)
        if kind == "direct_call":
            self.export.add("call_site", "image-1", Address(site), "direct", Address(target), "", None, None, None)
            self.export.add("line_span", f"line:{site}", "file", random.randint(1, 6))
            self.export.add("call_line", "image-1", Address(site), f"line:{site}")
            if inlined:
                self.export.add("call_inline", "image-1", Address(site), "inline:small")
        led = [body for body in inside if kind == "direct_call" or body not in callers]
        found = {owner or self.ANY for body in led for owner in self.bodies[body][1]} or ({self.ANY} if not inside else set())
        owners = {owner for body in callers for owner in self.bodies[body][1]}
        for owner in owners:
            self.calls[owner] |= found
        if inlined:
            # Back to the code around it is no call, unless that function starts there.
            back = {owner for owner in owners if self.functions[owner] != target} if kind != "direct_call" and len(owners) == 1 else set()
            self.calls["small"] |= (found | {name for name, start in self.functions.items() if start == target}) - back

    def reached(self, function):
        """All that this function can run, or None if that can be anything."""
        found, more = set(), [function]
        while more:
            if (name := more.pop()) == self.ANY:
                return None
            if name not in found:
                found.add(name)
                more += self.calls[name]
        return found


def check_random_programs(folder, seed, programs):
    """How many pairs are ruled out in these programs. None of them may be one that the machine code allows."""
    random, ruled_out = Random(seed), 0
    names = ["run", "step", "leaf", "idle", "small"]
    case = Case(folder, [(name, line) for line, name in enumerate(names, 1)])
    pairs = [(source, target) for source in names for target in names if source != target]
    asked = [{"item": number, "from": {"function": case.keys[source]}, "to": {"function": case.keys[target]}}
             for number, (source, target) in enumerate(pairs)]
    for number in range(programs):
        machine = Machine(folder / str(number), random)
        convert(case, machine.export)
        machine.export.db.close()
        query_pairs([folder / "loaded.sqlite"], asked, folder / "pairs")
        for answer in map(json.loads, (folder / "pairs").read_text(encoding="utf-8").splitlines()):
            source, target = pairs[answer["item"]]
            if answer["result"] == "not_reachable":
                ruled_out += 1
                reached = machine.reached(source)
                assert reached is not None and target not in reached, (seed, number, source, target)
        (folder / f"evidence{ONE[0]}.jsonl").unlink()
    return ruled_out


def test_no_function_that_the_machine_code_can_reach_is_ruled_out(tmp_path):
    assert check_random_programs(tmp_path, 1, 40) > 40
