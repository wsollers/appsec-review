"""What a question has to show before a no to it counts: each case is a no that would hide something that wasn't shown."""
from __future__ import annotations

import json

import pytest

from appsec_review.reachability.store import Gap, Program
from appsec_review.review import reach_judgments
from appsec_review.review.lead_first_check_sources import SourceBlock
from appsec_review.review.reach_judgment_estimate import FolderSources
from appsec_review.review.reach_judgment_evidence import may_be_code
from appsec_review.review.reach_judgment_text import Evidence, Way, split
from tests.unit.review.test_reach_judgment_evidence import (
    ASIDE, FILES, FUNCTIONS, HANDED_BACK, KEPT, LONG, SINK, THREAD_START, Model, also_shown, folder, item_question, judge, records, store)

MANY = 3_000
SHORT = "evidence_shortened"


def answers(tmp_path, answer, *, files=(), functions=(), edges=(), source=None, room=64_000, then=None, **options):
    """Judge ``parse``, which gets what ``current_sink`` may hand back. ``answer`` is the one about that, a no by default;
    ``then`` the one about ``parse``."""
    def rule(finding, lines, count):
        one = answer if finding["question"] == "hand_back" else then or "no"
        return one(finding, lines, count) if callable(one) else one

    files = {**FILES, **dict(files)}
    model = Model(rule)
    place = store(tmp_path / "a.sqlite", [*HANDED_BACK, *edges], "current_sink", {**FUNCTIONS, **dict(functions)}, **options)
    decided, _, _ = judge(tmp_path, place, model, "parse", files=files, sources=source and source(folder(tmp_path, files)), room=room)
    found = {}
    for finding, lines in model.shown:                      # the last request about each
        found[finding["question"]] = finding, lines
    return decided["parse"], records(tmp_path), found


def verdict(record):
    """What came of a question: ``no`` only if two of them count."""
    return record["effect"] if record["status"] is None else record["status"]


def counts(tmp_path, **options):
    """Whether a no to the hand-back counts. A yes to it always does."""
    given = {}
    for answer in ("yes", "no"):
        (tmp_path / answer).mkdir()
        _, found, shown = answers(tmp_path / answer, answer, **options)
        given[answer] = verdict(found["hand_back"])
    assert given["yes"] == "yes" and given["no"] in ("no", SHORT)
    assert len(found["hand_back"]["looks"]) == (2 if given["no"] == "no" else 1)
    return given["no"] == "no", found["hand_back"], shown["hand_back"]


def after(reason, then="no"):
    """Can't tell at first, for this reason."""
    return lambda _finding, _lines, count: ("cannot_tell", reason) if count == 1 else then


def test_a_no_counts_when_everything_is_shown(tmp_path):
    whole, record, _ = counts(tmp_path)
    assert whole and "not_shown" not in record


# -- lines -------------------------------------------------------------------------------------------
def test_a_long_line_is_read_and_shown_to_its_end(tmp_path):
    long = "\treturn own_sink ? own_sink : " + "first(1) + " * 60 + "far_sink;"
    source = "static CSink *far_sink;\n" + SINK.replace("\treturn own_sink ? own_sink : shared_sink;", long)
    functions = {**FUNCTIONS, "set_shared_sink": ("src/sink.cpp", 5, 8), "current_sink": ("src/sink.cpp", 10, 13)}
    whole, _, (finding, lines) = counts(tmp_path, files={"src/sink.cpp": source}, functions=functions)
    assert whole and also_shown(finding) == ["far_sink", "own_sink"] and lines["src/sink.cpp"][12] == f" {long}"


def test_a_no_about_a_line_that_does_not_fit_does_not_count(tmp_path):
    too_long = " + first(1)" * 40_000
    whole, _, (_, lines) = counts(tmp_path, files={"src/sink.cpp": SINK.replace(": shared_sink;", f": shared_sink{too_long};")})
    assert not whole and lines["src/sink.cpp"][11].endswith("...[line cut]")

    state, found, shown = answers(tmp_path, "no", files={"src/parse.cpp": f"int parse(CPacket *packet)\n{{\n\treturn packet->m_Size{too_long};\n}}\n"})
    assert state == KEPT and found["item"]["status"] == "evidence_shortened" and "item" not in shown


# -- what is looked up at once ------------------------------------------------------------------------
@pytest.mark.parametrize(("uses", "whole"), [(1, True), (LONG, False)])
def test_a_variable_whose_lines_cannot_all_be_shown_is_named_and_a_no_does_not_count(tmp_path, uses, whole):
    found, record, _ = counts(tmp_path, files={"src/uses.cpp": "int n = shared_sink == 0;\n" * uses})
    assert found == whole and list(record.get("not_shown", ())) == ([] if whole else ["shared_sink"])


@pytest.mark.parametrize("path", ["src/sinks.inc", "src/sinks.def", "src/sinks.y", "src/sinks.hlsl", "src/SINKS"])
def test_a_variable_that_is_set_in_an_included_file_is_shown_with_that_line(tmp_path, path):
    _, _, (_, lines) = counts(tmp_path, files={path: "shared_sink = connect();\n"})
    assert lines[path] == {1: " shared_sink = connect();"}


def test_only_documents_and_data_are_never_code():
    assert all(map(may_be_code, ("a.cpp", "a.inc", "a.DEF", "a.cu", "a.unknown", "Makefile", "cmake/CMakeLists.txt")))
    assert not any(map(may_be_code, ("a.md", "docs/a.TXT", "LICENSE", "a.json", "README")))


class Part(FolderSources):
    """Only has the first lines of ``start_thread``."""

    def block(self, path, first, last, *, name, limit, around=None):
        found = super().block(path, first, last, name=name, limit=limit, around=around)
        return found if name != "start_thread" else SourceBlock("code", path, first, found.lines[:2], name, "shortened")


@pytest.mark.parametrize(("part", "bodyless", "why"), [
    (False, (), None), (True, (), reach_judgments.NOT_ALL), (False, ("start_thread",), reach_judgments.NO_BODY)])
def test_the_function_that_gets_a_pointer_is_shown_whole_or_a_no_does_not_count(tmp_path, part, bodyless, why):
    for answer in ("no", "yes"):
        model = Model(lambda *_, answer=answer: answer)
        place = store(tmp_path / f"{answer}.sqlite", THREAD_START, "listen", bodyless=bodyless)
        judge(tmp_path, place, model, "worker", sources=(Part if part else FolderSources)(folder(tmp_path, FILES)))
        record = records(tmp_path)["call"]
        assert verdict(record) == ("yes" if answer == "yes" else SHORT if why else "no")
        assert record.get("not_shown") == ({"start_thread": why} if why else None)
        assert also_shown(model.shown[0][0]) == ([] if why else ["start_thread"])


# -- a variable that other code can change -------------------------------------------------------------
LOAD = {"src/load.cpp": "void load()\n{\n\tread_into(&shared_sink);\n}\n",
        "src/read.cpp": "void read_into(CSink **out)\n{\n\t*out = connect();\n}\n"}
READ_INTO = {"functions": {"read_into": ("src/read.cpp", 1, 4)}, "edges": [("main", "read_into", "direct_call", 4)]}


def test_a_no_does_not_count_while_code_that_is_not_shown_gets_the_address(tmp_path):
    whole, record, (finding, _) = counts(tmp_path, files=LOAD, **READ_INTO)
    told = next(one for one in finding["also_shown"] if one["name"] == "shared_sink")
    assert not whole and record["not_shown"] == {"shared_sink": reach_judgments.MAY_CHANGE}
    assert told["may_also_change_it"] == [{"function": "read_into", "path": "src/load.cpp", "line": 3}]


def test_it_counts_once_the_code_that_gets_the_address_is_shown(tmp_path):
    _, found, shown = answers(tmp_path, after("What `read_into()` does isn't shown."), files=LOAD, **READ_INTO)
    finding, lines = shown["hand_back"]
    assert verdict(found["hand_back"]) == "no" and "not_shown" not in found["hand_back"] and lines["src/read.cpp"][3] == " \t*out = connect();"
    assert all("may_also_change_it" not in one for one in finding["also_shown"])


def test_a_function_that_can_only_read_what_it_gets_does_not_matter(tmp_path):
    files = {"src/load.cpp": "void load()\n{\n\tread_into(shared_sink);\n}\n",
             "src/read.cpp": "void read_into(const CSink *in)\n{\n\tuse(*in);\n}\n"}
    assert counts(tmp_path, files=files, **READ_INTO)[0]


@pytest.mark.parametrize(("path", "whole"), [(None, True), ("/usr/include/atomic", True), ("", False), ("src/read.cpp", False)])
def test_the_line_with_a_standard_method_shows_the_write_unless_the_project_has_one_of_that_name(tmp_path, path, whole):
    files = {"src/load.cpp": "void load()\n{\n\tshared_sink.store(connect());\n}\n",
             "src/read.cpp": "void CHolder::store(CSink *in)\n{\n\tm_pSink = in ? in : other();\n}\n"}
    known = {} if path is None else {"functions": {"CHolder::store": (path, 1, 4)}, "edges": [("main", "CHolder::store", "direct_call", 4)]}
    assert counts(tmp_path, files=files, **known)[0] == whole


# -- functions that an answer names --------------------------------------------------------------------
def getters(*classes, first=1):
    """``Get`` of these classes, one line each, all called by ``main``."""
    names = [f"{name}::Get" for name in classes]
    return {"files": {"src/get.cpp": "".join(f"int {name}() {{ return 1; }}\n" for name in names)},
            "functions": {name: ("src/get.cpp", at, at) for at, name in enumerate(names, start=first)},
            "edges": [("main", "fill", "direct_call", 4), *(("main", name, "direct_call", 4) for name in names)]}


def test_a_function_of_another_class_does_not_stand_for_the_named_one(tmp_path):
    _, found, shown = answers(tmp_path, after("`CReader::Get()` and `fill()` aren't shown."), **getters("CBox"))
    finding, lines = shown["hand_back"]
    assert verdict(found["hand_back"]) == SHORT and found["hand_back"]["not_shown"] == {"CReader::Get": reach_judgments.OTHER_CLASS}
    assert "fill" in also_shown(finding) and "src/get.cpp" not in lines


@pytest.mark.parametrize("virtual", [False, True])
def test_only_the_named_class_is_shown_unless_another_one_can_override_it(tmp_path, virtual):
    options = {"virtual": ("CReader::Get", "CBox::Get")} if virtual else {}
    _, found, shown = answers(tmp_path, after("`CReader::Get()` isn't shown."), **getters("CBox", "CReader"), **options)
    assert verdict(found["hand_back"]) == "no" and set(shown["hand_back"][1]["src/get.cpp"]) == ({1, 2} if virtual else {2})


def test_more_functions_than_a_request_holds_are_counted_after_the_class_is_known(tmp_path):
    classes = [*(f"CBox{number}" for number in range(MANY)), "CReader"]
    for name, given, why in (("CReader::Get", "no", None), ("Get", SHORT, {"Get": reach_judgments.TOO_LONG})):
        _, record, shown = answers(tmp_path, after(f"`{name}()` and `fill()` aren't shown."), **getters(*classes), room=20_000)
        assert verdict(record["hand_back"]) == given and record["hand_back"].get("not_shown") == why
        assert set(shown["hand_back"][1].get("src/get.cpp", ())) == (set() if why else {MANY + 1})


def test_functions_that_are_too_many_to_show_are_not_even_looked_at(tmp_path, monkeypatch):
    looked_at = []
    monkeypatch.setattr(Program, "function", lambda self, number, real=Program.function: looked_at.append(number) or real(self, number))
    boxes = getters(*(f"CBox{number}" for number in range(MANY)))
    state, found, _ = answers(tmp_path, "no", then=after("Who calls `Get()` isn't shown."), **boxes, room=20_000)
    assert state == KEPT and found["item"]["not_shown"] == {"Get": reach_judgments.TOO_LONG} and len(looked_at) < MANY


@pytest.mark.parametrize(("declared", "given"), [("virtual void Run(int size);", SHORT), ("virtual void Run(int size) = 0;", "no")])
def test_an_override_without_source_is_named_and_a_no_does_not_count(tmp_path, declared, given):
    options = {"files": {"src/run.cpp": "void CFile::Run(int size)\n{\n\tuse(size);\n}\n", "src/run.h": f"struct CBase {{\n\t{declared}\n}};\n"},
               "functions": {"CFile::Run": ("src/run.cpp", 1, 4), "CBase::Run": ("src/run.h", 2, 2)},
               "edges": [("main", "CFile::Run", "virtual_call", 4), ("main", "CBase::Run", "virtual_call", 4)],
               "virtual": ("CFile::Run", "CBase::Run"), "bodyless": ("CBase::Run",)}
    _, record, shown = answers(tmp_path, after("`CFile::Run()` isn't shown."), **options)
    told = next(one for one in shown["hand_back"][0]["also_shown"] if one["name"] == "CFile::Run")
    assert verdict(record["hand_back"]) == given and told.get("without_source") == (["CBase::Run"] if given == SHORT else None)
    assert record["hand_back"].get("not_shown") == ({"CFile::Run": reach_judgments.NOT_EVERY} if given == SHORT else None)


def test_a_name_without_source_leaves_the_no_uncounted_and_a_question_about_an_item_unasked(tmp_path):
    options = {"functions": {"outside": ("src/outside.cpp", 1, 1)}, "bodyless": ("outside",),
               "edges": [("main", "fill", "direct_call", 4), ("main", "outside", "direct_call", 4)]}
    reason = "`outside()` and `fill()` aren't shown."
    _, found, shown = answers(tmp_path, after(reason), **options)
    assert verdict(found["hand_back"]) == SHORT and found["hand_back"]["not_shown"] == {"outside": reach_judgments.NO_BODY}
    assert "fill" in also_shown(shown["hand_back"][0])                          # a yes would count, so it is asked again

    state, found, _ = answers(tmp_path, "no", then=after(reason), **options)
    assert state == KEPT and found["item"]["not_shown"] == {"outside": reach_judgments.NO_BODY} and len(found["item"]["looks"]) == 1


def test_a_name_that_is_local_in_only_one_of_the_shown_functions_is_looked_up(tmp_path):
    reason = "Where `packet` comes from isn't shown."
    state, found, _ = answers(tmp_path, "no", then=after(reason))
    assert state == KEPT and found["item"]["local"] == ["packet"] and "looked_up" not in found["item"]

    main = "int main()\n{\n\tlisten();\n\tparse(current_sink(), packet);\n}\n"
    state, found, shown = answers(tmp_path, "no", then=after(reason),
                                  files={"src/main.cpp": main, "src/first.cpp": "CPacket *packet = nullptr;\n"})
    assert state == ASIDE and found["item"]["looked_up"] == ["packet"] and "src/first.cpp" in shown["item"][1]


# -- callers --------------------------------------------------------------------------------------------
SERVE = {"src/serve.cpp": "void serve()\n{\n\tparse(current_sink());\n}\n", "src/boot.cpp": "void boot()\n{\n\tserve();\n}\n"}


class NoIndex(FolderSources):
    """Doesn't know all files with this name."""

    unsure = "serve"

    def naming(self, word):
        return super().naming(word)[0], word != self.unsure


@pytest.mark.parametrize(("bodyless", "source", "why"), [
    ((), FolderSources, None), (("boot",), FolderSources, reach_judgments.NOT_ALL), ((), NoIndex, reach_judgments.MORE_CALLERS)])
def test_the_callers_of_a_shown_function_that_the_answer_names_are_added(tmp_path, bodyless, source, why):
    functions = {**FUNCTIONS, "serve": ("src/serve.cpp", 1, 4), "boot": ("src/boot.cpp", 1, 4)}
    edges = [("main", "serve", "direct_call", 3), ("main", "boot", "direct_call", 3), ("boot", "serve", "direct_call", 3), ("serve", "current_sink", "direct_call", 3),
             ("serve", "parse", "direct_call", 3)]
    files = {**FILES, **SERVE}
    model = Model(item_question(after("Who calls `serve()` isn't shown.")))
    decided, _, _ = judge(tmp_path, store(tmp_path / "a.sqlite", edges, "current_sink", functions, bodyless=bodyless), model, "parse",
                          sources=source(folder(tmp_path, files)))
    asked = [(finding, lines) for finding, lines in model.shown if finding["question"] == "item"]
    record = records(tmp_path)["item"]
    assert "src/boot.cpp" not in asked[0][1] and decided == {"parse": KEPT if why else ASIDE}
    assert record.get("not_shown") == ({"serve": why} if why else None)
    if why:
        assert len(asked) == 1                                                  # a no couldn't count
    else:
        told = next(one for one in asked[1][0]["also_shown"] if one["name"] == "serve")
        assert told["what"] == reach_judgments.WHAT_CALLERS and [one["name"] for one in told["functions"][0]["callers"]] == ["boot", "main"]
        assert asked[1][1]["src/boot.cpp"][3] == " \tserve();"


def test_a_caller_that_is_shown_in_part_can_not_be_split_off():
    whole = SourceBlock("code", "a.cpp", 1, ("1| a();", "2| b();"))
    for block, parts in ((whole, 1), (SourceBlock("code", "a.cpp", 1, ("1| a();",), "", "shortened"), 0), (whole.with_cut([2]), 0)):
        assert len(split(Evidence({"question": "item"}, None, [Way("callers", {"name": "a"}, lambda block=block: block)]), 5_000)) == parts


def test_a_list_of_places_that_is_cut_says_so(tmp_path, monkeypatch):
    names = [f"keep{number}" for number in range(100)]
    files = {"src/keep.cpp": "".join(f"void {name}() {{ kept = worker; }}\n" for name in names)}
    functions = {**FUNCTIONS, **{name: ("src/keep.cpp", at, at) for at, name in enumerate(names, start=1)}}
    edges = [*THREAD_START, *((name, "worker", "address_taken", at) for at, name in enumerate(names, start=1))]
    for most, given in ((8, "no"), (0.01, SHORT)):
        monkeypatch.setattr(reach_judgments, "MOST_REQUESTS", most)
        model = Model(lambda *_: "no")
        judge(tmp_path, store(tmp_path / f"{given}.sqlite", edges, "listen", functions), model, "worker", files={**FILES, **files})
        places = model.shown[0][0]["address_taken_at"]
        record = records(tmp_path)["call"]
        assert verdict(record) == given
        if given == "no":
            assert len(places) == 100 and "left_out" not in record
        else:
            assert places[-1] == "there are more" and record["left_out"] == 100 - (len(places) - 1) > 0


# -- where the input comes from ------------------------------------------------------------------------
@pytest.mark.parametrize("share", [2, 1_000])
def test_every_function_with_input_that_it_calls_is_named_or_a_no_does_not_count(tmp_path, monkeypatch, share):
    monkeypatch.setattr(reach_judgments, "NAMES_SHARE", share)
    names = [f"reader{number}" for number in range(12)]
    state, found, shown = answers(
        tmp_path, "no", files={"src/readers.cpp": "".join(f"int {name}() {{ return recv(); }}\n" for name in names)},
        functions={name: ("src/readers.cpp", at, at) for at, name in enumerate(names, start=1)},
        edges=[("parse", name, "direct_call", 3) for name in names], readers=names)
    if share == 2:
        assert state == ASIDE and set(names) <= {one.get("name") for one in shown["item"][0]["input_from"]}
    else:
        assert state == KEPT and found["item"]["status"] == "evidence_shortened" and "item" not in shown


@pytest.mark.parametrize("share", [2, 1_000])
def test_every_way_that_input_may_be_handed_back_is_named_or_a_no_does_not_count(tmp_path, monkeypatch, share):
    monkeypatch.setattr(reach_judgments, "NAMES_SHARE", share)
    names = [f"user{number}" for number in range(10)]
    whole, _, (finding, _) = counts(
        tmp_path, files={"src/users.cpp": "".join(f"void {name}() {{ take(current_sink()); }}\n" for name in names)},
        functions={name: ("src/users.cpp", at, at) for at, name in enumerate(names, start=1)},
        edges=[("current_sink", name, "input_returned_possible", at, f"argument {at} of current_sink") for at, name in enumerate(names, start=1)])
    named = finding["suspected_through"]
    if share == 2:
        assert whole and {f"argument {at} of current_sink" for at in range(1, 11)} <= set(named)
    else:
        assert not whole and named[-1].endswith(" more ways") and len(named) < 10


def test_a_no_counts_only_for_the_build_that_shows_everything(tmp_path, monkeypatch):
    before = reach_judgments._Step._hand_back

    def hand_back(self, at, key):
        shown = before(self, at, key)
        shown.whole = shown.whole and at != 1
        return shown

    monkeypatch.setattr(reach_judgments._Step, "_hand_back", hand_back)
    stores = [store(tmp_path / f"{build}.sqlite", HANDED_BACK, "current_sink", build=build) for build in ("client", "server")]
    judge(tmp_path, stores, Model(lambda *_: "no"), "parse")
    rows = [json.loads(line) for line in next(tmp_path.glob("*.judgments.jsonl")).read_text().splitlines()]
    given = {row["id"][-4:] == "-cut": verdict(row) for row in rows if row["kind"] == "hand_back"}
    assert given == {False: "no", True: SHORT}


# -- callers outside the analysed builds ---------------------------------------------------------------
@pytest.mark.parametrize(("path", "text", "lines"), [
    ("tests/parse_test.cpp", "TEST(Parse, Short)\n{\n\tparse(&short_packet);\n}\n", [3]),
    ("tools/run.py", "import game\ngame.parse(b'1')\n", [2]),
    ("tests/parse_test.cpp", "int parse(CPacket *packet);\n", None),            # only declares it
    ("tests/parse_test.cpp", "// parse(packet) isn't tested\n", None),
    ("tests/parse_test.cpp", "int n = parse_all(packet);\n", None),
    ("docs/parse.md", "Call parse(packet).\n", None)])
def test_a_place_outside_the_builds_that_names_the_function_is_shown_and_the_answer_is_the_models(tmp_path, path, text, lines):
    state, _, shown = answers(tmp_path, "no", files={path: text})
    finding, source = shown["item"]
    if lines is None:
        assert "named_outside_the_build" not in finding and "about_named_outside_the_build" not in finding and path not in source
    else:
        assert finding["named_outside_the_build"] == [{"path": path, "lines": lines}] and set(lines) <= set(source[path])
        assert finding["about_named_outside_the_build"] == reach_judgments.OUTSIDE_NOTE
    assert state == ASIDE                                                       # both noes were given with that in view


@pytest.mark.parametrize(("gaps", "build_files", "shown"), [
    ([], (), True),
    ([Gap("source_file_not_compiled", path="tests/parse_test.cpp")], (), True),         # the store names the file for this only
    ([Gap("source_file_not_compiled", path="tests/parse_test.cpp")], ("src/main.cpp",), True),
    ([Gap("callers_not_recorded", path="tests/parse_test.cpp")], (), True),             # another compiler builds it
    ([], ("tests/parse_test.cpp",), False)])
def test_a_file_that_the_store_names_only_for_a_gap_is_outside_the_build(tmp_path, gaps, build_files, shown):
    model = Model(lambda *_: "no")
    place = store(tmp_path / "a.sqlite", [HANDED_BACK[0], ("main", "parse", "direct_call", 4)], "current_sink",
                  gaps=gaps, build_files=build_files)
    judge(tmp_path, place, model, "parse", files={**FILES, "tests/parse_test.cpp": "int n = parse(&packet);\n"})
    finding = next(one for one, _ in reversed(model.shown) if one["question"] == "item")
    assert finding.get("named_outside_the_build") == ([{"path": "tests/parse_test.cpp", "lines": [1]}] if shown else None)


@pytest.mark.parametrize(("name", "text", "shown"), [
    ("Parser::lambda_7::operator void (*)(CPacket *)", "void run();\nvoid other(void) {}\n", False),
    ("Parser::operator bool", "bool ready = false;\n", False),
    ("Parser::use", "parser.use(packet);\n", True),
    ("operator delete", "delete packet;\n", True)])
def test_the_type_that_an_operator_converts_to_is_not_its_name(tmp_path, name, text, shown):
    model = Model(lambda *_: "no")
    place = store(tmp_path / "a.sqlite", [HANDED_BACK[0], ("main", name, "direct_call", 4)], "current_sink",
                  {**FUNCTIONS, name: FUNCTIONS["parse"]})
    judge(tmp_path, place, model, name, files={**FILES, "tests/other.cpp": text})
    finding, = (one for one, _ in model.shown[-1:])
    assert finding["question"] == "item" and ("named_outside_the_build" in finding) == shown


def test_no_callers_is_no_ground_for_a_no_without_a_complete_index(tmp_path):
    class Unsure(NoIndex):
        unsure = "parse"

    state, found, shown = answers(tmp_path, "no", source=Unsure)
    assert state == KEPT and found["item"]["status"] == "evidence_shortened" and "item" not in shown


def test_an_outside_place_that_cannot_be_read_keeps_the_question_unasked(tmp_path):
    class Unreadable(FolderSources):
        def text(self, path):
            return None if path == "tests/parse_test.cpp" else super().text(path)

    state, found, _ = answers(tmp_path, "no", source=Unreadable, files={"tests/parse_test.cpp": "int n = parse(&packet);\n"})
    assert state == KEPT and found["item"]["status"] == "evidence_shortened"
