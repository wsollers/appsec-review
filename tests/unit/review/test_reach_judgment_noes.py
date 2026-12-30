"""What a question has to show before a no to it counts: each case is a no that would hide something that wasn't shown."""
from __future__ import annotations

import json

import pytest

from appsec_review.reachability.store import Gap, Program, Unresolved
from appsec_review.review import reach_judgments
from appsec_review.review.lead_first_check_sources import SourceBlock
from appsec_review.review.reach_judgment_estimate import FolderSources
from appsec_review.review.reach_judgment_evidence import may_be_code
from appsec_review.review.reach_judgment_text import Evidence, Way, split
from tests.unit.review.test_reach_judgment_evidence import (
    ASIDE, FILES, FUNCTIONS, HANDED_BACK, JUDGED, KEPT, LONG, SINK, THREAD_START, Model, also_shown, folder, item_question, judge, long_source,
    records, store)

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
    long = "\treturn own_sink ? own_sink : " + "1 + " * 90 + "far_sink;"
    source = "static const CSink *far_sink;\n" + SINK.replace("\treturn own_sink ? own_sink : shared_sink;", long)
    functions = {**FUNCTIONS, "set_shared_sink": ("src/sink.cpp", 5, 8), "current_sink": ("src/sink.cpp", 10, 13)}
    whole, _, (finding, lines) = counts(tmp_path, files={"src/sink.cpp": source}, functions=functions)
    assert whole and also_shown(finding) == ["own_sink", "far_sink"] and lines["src/sink.cpp"][12] == f" {long}"


def test_a_no_about_a_line_that_does_not_fit_does_not_count(tmp_path):
    too_long = f' + first("{"1 " * 220_000}")'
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


@pytest.mark.parametrize(("call", "missing"), [
    ("start_thread(worker, nullptr);", {}),
    ("start_thread(worker,\n\t\tg_lost);", {"g_lost": reach_judgments.MAY_CHANGE}),              # on the line after the one of the call
    ("start_thread(worker,\n#ifdef SERVER\n\t\tnullptr\n#endif\n\t);", {"src/server.cpp:9": reach_judgments.NOT_ALL})])
def test_the_whole_statement_of_a_call_is_read_for_the_names_that_it_uses(tmp_path, call, missing):
    files = {**FILES, "src/server.cpp": FILES["src/server.cpp"].replace("start_thread(worker, nullptr);", call)}
    functions = {**FUNCTIONS, "listen": ("src/server.cpp", 6, 10 + call.count("\n"))}
    model = Model(lambda *_: "no")
    judge(tmp_path, store(tmp_path / "a.sqlite", THREAD_START, "listen", functions), model, "worker", files=files)
    record = records(tmp_path)["call"]
    assert record.get("not_shown", {}) == missing and verdict(record) == (SHORT if missing else "no")


# A type of which an object does nothing by itself, so that only the lines with a variable count.
PLAIN = {"src/state.h": "struct CState\n{\n\tint m_Part;\n};\n"}


# -- a variable that other code can change -------------------------------------------------------------
LOAD = {"src/load.cpp": "void load()\n{\n\tread_into(&shared_sink);\n}\n",
        "src/read.cpp": "void read_into(CSink **out)\n{\n\t*out = connect();\n}\n"}
READ_INTO = {"functions": {"read_into": ("src/read.cpp", 1, 4)}, "edges": [("main", "read_into", "direct_call", 4)]}


def test_a_no_does_not_count_while_code_that_is_not_shown_gets_the_address(tmp_path):
    whole, record, (finding, _) = counts(tmp_path, files=LOAD, **READ_INTO)
    told = next(one for one in finding["also_shown"] if one["name"] == "shared_sink")
    assert not whole and record["not_shown"] == {"shared_sink": reach_judgments.MAY_CHANGE}
    assert told["may_also_change_it"] == [{"function": "read_into", "path": "src/load.cpp", "line": 3}]


def test_it_does_not_count_either_when_the_code_that_gets_the_address_is_shown(tmp_path):
    """That code can keep the address or hand it on."""
    _, found, shown = answers(tmp_path, after("What `read_into()` does isn't shown."), files=LOAD, **READ_INTO)
    finding, lines = shown["hand_back"]
    assert lines["src/read.cpp"][3] == " \t*out = connect();" and any("may_also_change_it" in one for one in finding["also_shown"])
    assert verdict(found["hand_back"]) == SHORT and found["hand_back"]["not_shown"] == {"shared_sink": reach_judgments.MAY_CHANGE}


@pytest.mark.parametrize(("declared", "line"), [
    ("CState g_state", "if(g_state) return;"),                      # the only one with which a no counts
    *(("CState g_state", line) for line in (
        "g_state->Fill(packet);", "g_state.load(packet);", "g_state.count(packet);", "swap(g_state, packet);", "size(g_state, packet);",
        "g_state.Fill<int>(packet);", "g_state(packet);", "(g_state.*fn)(packet);", "read_into(ok ? g_state : other);", "Reader r{g_state};")),
    ("char g_state[4]", "iov.iov_base = g_state;")])
def test_a_form_in_which_code_may_change_a_variable_is_never_missed(tmp_path, declared, line):
    source = f"static {declared};\n" + SINK.replace("own_sink : shared_sink", "own_sink : (g_state ? shared_sink : nullptr)")
    whole, record, _ = counts(tmp_path, files={**PLAIN, "src/sink.cpp": source, "src/load.cpp": f"void load(CPacket *packet)\n{{\n\t{line}\n}}\n"},
                              functions={"set_shared_sink": ("src/sink.cpp", 5, 8), "current_sink": ("src/sink.cpp", 10, 13)})
    assert whole == line.startswith("if(") and record.get("not_shown") == (None if whole else {"g_state": reach_judgments.MAY_CHANGE})


SELF = "class CVar\n{\npublic:\n\tCVar(const char *pName, int Value) { g_vars.add(this); }\n\tint m_Value;\n};\n"
HOLDS = "struct CState\n{\n\tint n;\n\tCVar m_Var{\"state\", 30};\n};\n"


@pytest.mark.parametrize(("declared", "types", "whole"), [
    *((declared, SELF, False) for declared in (
        'static CVar g_state("state", 30);', 'static CVar g_state{"state", 30};', 'static CVar g_state = CVar("state", 30);', "static CVar g_state;",
        'const CVar g_state("state", 30);', "static CVar g_state[4];", "static std::vector<CVar> g_state;", "static struct CVar g_state;")),
    ('static CVarOf<bool> g_state("state", true);', "template<class T> class CVarOf { };\n", False),
    ('static cl::opt<bool> g_state("state", cl::init(true));', "", False),
    ("static CState g_state;", SELF + HOLDS, False),
    ('auto g_state = CVar("state", 30);', SELF, False), ("static CSetting g_state;", SELF + "using CSetting = CVar;\n", False),
    ("static CSetting g_state;", SELF + "typedef CVar CSetting;\n", False), ("static CState g_state;", "", False),    # not known what it is
    ("static CState g_state;", PLAIN["src/state.h"], True), ("static CVar *g_state;", SELF, True), ("static int g_state;", SELF, True)])
def test_an_object_that_can_give_itself_away_can_change_without_its_name(tmp_path, declared, types, whole):
    source = f"{declared}\n" + SINK.replace("own_sink : shared_sink", "own_sink : (g_state ? shared_sink : nullptr)")
    counted, record, _ = counts(tmp_path, files={"src/sink.cpp": source, "src/var.h": types}, functions={
        "set_shared_sink": ("src/sink.cpp", 5, 8), "current_sink": ("src/sink.cpp", 10, 13)})
    assert counted == whole and record.get("not_shown", {}) == ({} if whole else {"g_state": reach_judgments.MAY_CHANGE})


@pytest.mark.parametrize("body", [
    "m_pOwn->n = Read();", "m_Cached = Read();", "const_cast<CState *>(this)->n = Read();"])
def test_a_const_method_can_write(tmp_path, body):
    files = {"src/sink.cpp": "static CState g_state;\n" + SINK.replace("own_sink : shared_sink", "own_sink : (g_state ? shared_sink : nullptr)"),
             "src/state.h": "class CState\n{\n\tCOwn *m_pOwn;\n\tmutable int m_Cached;\n\tint n;\npublic:\n\tint Get() const;\n};\n",
             "src/state.cpp": f"int CState::Get() const\n{{\n\t{body}\n\treturn 1;\n}}\n",
             "src/load.cpp": "void load()\n{\n\tint n = g_state.Get();\n}\n"}
    whole, record, _ = counts(tmp_path, files=files, edges=[("main", "load", "direct_call", 4), ("load", "CState::Get", "direct_call", 3)], functions={
        "CState::Get": ("src/state.cpp", 1, 5), "load": ("src/load.cpp", 1, 4),
        "set_shared_sink": ("src/sink.cpp", 5, 8), "current_sink": ("src/sink.cpp", 10, 13)})
    assert not whole and record["not_shown"] == {"g_state": reach_judgments.MAY_CHANGE}


@pytest.mark.parametrize(("declared", "whole"), [
    ('static CVar s_state("state", 30);', False), ("static const CVar s_state;", False), ('static int s_first, s_state = 2;', True),
    ("static const CVar *s_state = find();", True), ("static int &s_state = *find();", False), ("CVar s_state;", True), ('static CVar *s_first, s_state("state", 30);', False)])
def test_a_variable_of_a_function_that_stays_can_change_without_its_name_too(tmp_path, declared, whole):
    source = SINK.replace("\treturn own_sink ? own_sink : shared_sink;", f"\t{declared}\n\treturn s_state ? own_sink : shared_sink;")
    files = {"src/sink.cpp": source, "src/var.h": SELF, "src/find.cpp": "const CVar *find()\n{\n\treturn nullptr;\n}\n"}
    counted, record, _ = counts(tmp_path, files=files, edges=[("current_sink", "find", "direct_call", 11)], functions={
        "find": ("src/find.cpp", 1, 4), "current_sink": ("src/sink.cpp", 9, 13)})
    assert counted == whole and record.get("not_shown", {}) == ({} if whole else {"s_state": reach_judgments.MAY_CHANGE})


@pytest.mark.parametrize(("declared", "line", "own", "whole"), [
    ("char g_state[4]", "n = strlen(g_state);", "", True),
    ("char g_state[4]", "n = strlen(g_state);", "size_t strlen(char *text)\n{\n\ttext[0] = 0;\n}\n", False),    # not the one of the C library
    ("char g_state[4]", "n = strlen(g_state);", "RESULT(size_t)\nstrlen(\n\tchar *text)\n{\n\ttext[0] = 0;\n}\n", False),
    ("char g_state[4]", "n = strlen(g_state);", "size_t CText::strlen(char *text)\n{\n\ttext[0] = 0;\n}\n", False),
    ("char g_state[4]", "n = strlen(g_state);", "void run()\n{\n\tif(ok)\n\t\tstrlen(name);\n\tn = 1 + strlen(name) + std::strlen(\n\t\tname);\n}\n", True),
    ("char g_state[4]", "n = strlen(g_state);", "#define strlen(text) fill(text)\n", False),
    ("char g_state[4]", "n = strlen(g_state);", "MAKE(str, len)\n", False),       # only the store knows it: see ``functions``
    ("const int g_state = 1", "keep(&g_state);", "", True),
    ("int g_state = 1", "keep(&g_state);", "", False),
    ("const int g_state = 1", "keep(&g_state);", "extern int g_state;\n", False)])         # one of two declarations doesn't say so
def test_what_the_c_library_or_a_constant_allows_is_only_for_these(tmp_path, declared, line, own, whole):
    source = f"static {declared};\n" + SINK.replace("own_sink : shared_sink", "own_sink : (g_state ? shared_sink : nullptr)")
    files = {"src/sink.cpp": source, "src/load.cpp": f"void load(int n)\n{{\n\t{line}\n}}\n", "src/own.cpp": own}
    made = {"strlen": ("src/own.cpp", 1, 1)} if own.startswith("MAKE") else {}
    assert counts(tmp_path, files=files, edges=[("main", name, "direct_call", 4) for name in made], functions={
        "set_shared_sink": ("src/sink.cpp", 5, 8), "current_sink": ("src/sink.cpp", 10, 13), **made})[0] == whole


# -- a name that is used, and where it is declared --------------------------------------------------------
@pytest.mark.parametrize(("declared", "use", "found"), [
    ("static int g_state;", "g_state", True),
    ("struct CState g_state;", "g_state", True), ("enum state g_state;", "g_state", True),
    ("char g_state[SIZE(4)];", "g_state[0]", True), ("alignas(16) int g_state;", "g_state", True), ("namespace { int g_state; }", "g_state", True),
    ("__declspec(thread) int g_state;", "g_state", True), ("__attribute__((used)) int g_state;", "g_state", True), ("namespace game {\nint g_state;\n}", "g_state", True),
    ("CState g_state(64);", "g_state", True), ("CState g_state(SIZE);", "g_state", True),
    ("CBuf g_state(size);", "g_state", False), ("int (*g_state)(int);", "g_state", False),        # not clearly a variable
    ("DEFINE_BUFFER(g_state, 64);", "g_state[0]", False), ("extern int g_state;", "g_state", False),
    ("struct CSelf { int g_state; };", "g_state", False), ("static int g_state;\nstruct CSelf { int g_state; };", "g_state", False),
    ("static int g_state;", "current_sink()->g_state", False), ("", "g_state", False)])
def test_a_used_name_is_shown_with_all_its_lines_or_named_as_missing(tmp_path, declared, use, found):
    lines = declared.count("\n")
    source = f"{declared}\n" + SINK.replace("own_sink : shared_sink", f"own_sink : ({use} ? shared_sink : nullptr)")
    whole, record, (_, shown) = counts(
        tmp_path, files={**PLAIN, "src/sink.cpp": source, "src/load.cpp": "void load()\n{\n\tg_state = 1;\n}\n"},
        functions={"set_shared_sink": ("src/sink.cpp", 5 + lines, 8 + lines), "current_sink": ("src/sink.cpp", 10 + lines, 13 + lines)})
    assert whole == found and list(record.get("not_shown", ())) == ([] if found else ["g_state"])
    if found:
        assert shown["src/load.cpp"][3] == " \tg_state = 1;"


@pytest.mark.parametrize("other", ["struct g_state { int x; };", "#define g_state(x) use(x)", "enum { g_state = 4 };"])
def test_a_variable_with_the_name_of_something_else_is_not_taken_for_that(tmp_path, other):
    source = "static int g_state;\n" + SINK.replace("own_sink : shared_sink", "own_sink : (g_state ? shared_sink : nullptr)")
    whole, _, (_, shown) = counts(
        tmp_path, files={"src/sink.cpp": source, "src/load.cpp": "void load()\n{\n\tg_state = 1;\n}\n", "src/other.h": f"{other}\n"},
        functions={"set_shared_sink": ("src/sink.cpp", 5, 8), "current_sink": ("src/sink.cpp", 10, 13)})
    assert not whole or shown["src/load.cpp"][3] == " \tg_state = 1;"


@pytest.mark.parametrize(("body", "missing"), [
    ("(4)", ()), ("(current_sink())", ()), ("(far_sink)", ("far_sink",)),       # code that has ``PICK`` can set ``far_sink`` with it
    ("(current_sink() ? 1 : m_pSink)", ("m_pSink",)), ("(far_ ## sink)", ("PICK",)), ("(lost_sink())", ("lost_sink",))])
def test_what_a_used_macro_uses_is_looked_up_too(tmp_path, body, missing):
    source = f"#define PICK {body}\nstatic const CSink *far_sink;\n" + SINK.replace("own_sink : shared_sink", "own_sink : PICK")
    whole, record, (_, shown) = counts(
        tmp_path, files={"src/sink.cpp": source, "src/load.cpp": "void load()\n{\n\tfar_sink = nullptr;\n}\n"},
        functions={"set_shared_sink": ("src/sink.cpp", 6, 9), "current_sink": ("src/sink.cpp", 11, 14)})
    assert whole == (not missing) and set(record.get("not_shown", ())) == set(missing)
    assert ("src/load.cpp" in shown) == ("far_sink" in body)


@pytest.mark.parametrize(("bodyless", "long"), [((), False), (("far_sink",), False), ((), True)])
def test_a_function_of_another_file_that_the_code_calls_is_shown_or_named(tmp_path, bodyless, long):
    body = "\treturn pick(1);\n" * (4 * MANY if long else 1)
    source = SINK.replace("own_sink : shared_sink", "own_sink : far_sink()")
    whole, record, (_, shown) = counts(
        tmp_path, files={"src/sink.cpp": source, "src/far.cpp": f"const CSink *far_sink()\n{{\n{body}}}\n"}, bodyless=bodyless, room=30_000,
        functions={"far_sink": ("src/far.cpp", 1, 3 + body.count("\n"))}, edges=[("current_sink", "far_sink", "direct_call", 11)])
    shown_too = not bodyless and not long
    assert whole == shown_too and ("src/far.cpp" in shown) == shown_too
    assert list(record.get("not_shown", ())) == ([] if shown_too else ["far_sink"])


@pytest.mark.parametrize(("name", "path", "own", "whole"), [
    ("strlen", "/usr/include/string.h", "", True), ("fwrite", "/usr/include/stdio.h", "", True), ("qsort", "/usr/include/stdlib.h", "", False),
    ("strlen", "/usr/include/string.h", "#define strlen(text) fill(text)\n", False), ("strlen", "src/far.cpp", "MAKE(str, len)\n", False)])
def test_what_a_function_of_the_c_library_does_needs_no_source(tmp_path, name, path, own, whole):
    source = SINK.replace("own_sink : shared_sink", f"own_sink : ({name}(0) ? own_sink : nullptr)")
    counted, record, _ = counts(tmp_path, files={"src/sink.cpp": source, "src/far.cpp": own}, bodyless=(name,), functions={name: (path, 1, 1)},
                                edges=[("current_sink", name, "direct_call", 11)])
    assert counted == whole and list(record.get("not_shown", ())) == ([] if whole else [name])


@pytest.mark.parametrize(("defined", "whole"), [
    ("struct CCheck\n{\n\tint m_Limit;\n};\n", True), ("enum CCheck\n{\n\tNONE,\n};\n", True), ("typedef int CCheck;\n", True),
    ("class CCheck\n{\npublic:\n\tCCheck(int limit);\n\toperator bool() const;\n};\n", False)])
@pytest.mark.parametrize("known", [False, True])
def test_functions_of_a_type_can_run_without_their_name_when_the_code_makes_an_object(tmp_path, defined, whole, known):
    """Also if the program has the constructor, and so shows that one."""
    source = SINK.replace("own_sink : shared_sink", "own_sink : (CCheck(4) ? shared_sink : nullptr)")
    files = {"src/sink.cpp": source, "src/check.h": defined, "src/check.cpp": "CCheck::CCheck(int limit)\n{\n}\n"}
    options = {"functions": {"CCheck::CCheck": ("src/check.cpp", 1, 3)}, "edges": [("current_sink", "CCheck::CCheck", "direct_call", 11)]}
    counted, record, _ = counts(tmp_path, files=files, **(options if known and not whole else {}))
    assert counted == whole and dict(record.get("not_shown", {})) == ({} if whole else {"CCheck": reach_judgments.MADE})


def test_a_called_name_that_the_program_does_not_have_is_named(tmp_path):
    source = SINK.replace("own_sink : shared_sink", "own_sink : find_sink(shared_sink)")
    whole, record, _ = counts(tmp_path, files={"src/sink.cpp": source})
    assert not whole and record["not_shown"]["find_sink"] == reach_judgments.NO_FUNCTION


@pytest.mark.parametrize(("takes", "calls", "whole"), [
    ("const CSink *in", True, True), ("CSink *in", True, False), ("const CSink *&in", True, False),
    ("const CSink *in", False, False)])                     # the store doesn't say that this is the function that is called
def test_a_function_that_can_only_read_what_it_gets_does_not_matter(tmp_path, takes, calls, whole):
    files = {"src/load.cpp": "void load()\n{\n\tread_into(shared_sink);\n}\n",
             "src/read.cpp": f"void read_into({takes})\n{{\n\tuse(*in);\n}}\n"}
    assert counts(tmp_path, files=files, functions={"read_into": ("src/read.cpp", 1, 4), "load": ("src/load.cpp", 1, 4)}, edges=[
        ("main", "load", "direct_call", 4), ("load" if calls else "main", "read_into", "direct_call", 3)])[0] == whole


@pytest.mark.parametrize(("takes", "whole"), [("const CSink *in, int n", True), ("CSink *in, int n", False)])
def test_every_function_that_the_name_can_mean_has_to_only_read_it(tmp_path, takes, whole):
    files = {"src/load.cpp": "void load()\n{\n\tread_into(shared_sink);\n}\n",
             "src/read.cpp": f"void CBox::read_into(const CSink *in)\n{{\n}}\nvoid read_into({takes} = 0)\n{{\n}}\n"}
    names = {"CBox::read_into": ("src/read.cpp", 1, 3), "read_into": ("src/read.cpp", 4, 6)}
    assert counts(tmp_path, files=files, functions={**names, "load": ("src/load.cpp", 1, 4)}, edges=[
        ("main", "load", "direct_call", 4), *(("load", name, "direct_call", 3) for name in names)])[0] == whole


@pytest.mark.parametrize(("given", "whole"), [("g_state", True), ("g_state.m_Part", False)])
def test_a_constant_reference_to_a_part_can_be_one_to_something_new(tmp_path, given, whole):
    files = {**PLAIN, "src/sink.cpp": "static CState g_state;\n" + SINK.replace("own_sink : shared_sink", "own_sink : (g_state ? shared_sink : nullptr)"),
             "src/load.cpp": f"void load()\n{{\n\tread_into({given});\n}}\n", "src/read.cpp": "void read_into(const CState &in)\n{\n}\n"}
    assert counts(tmp_path, files=files, edges=[("main", "load", "direct_call", 4), ("load", "read_into", "direct_call", 3)], functions={
        "read_into": ("src/read.cpp", 1, 3), "load": ("src/load.cpp", 1, 4),
        "set_shared_sink": ("src/sink.cpp", 5, 8), "current_sink": ("src/sink.cpp", 10, 13)})[0] == whole


@pytest.mark.parametrize(("declared", "whole"), [
    ("std::atomic<const CSink *>", True), ("CHolder", False), ("holders::atomic<const CSink *>", False), ("auto", False)])
@pytest.mark.parametrize("known", [False, True])
def test_the_line_with_a_standard_method_shows_the_write_if_the_variable_has_a_standard_type(tmp_path, declared, whole, known):
    files = {"src/sink.cpp": SINK.replace("static const CSink *shared_sink = nullptr;", f"static {declared} shared_sink;"),
             "src/load.cpp": "void load()\n{\n\tshared_sink.store(nullptr);\n}\n",
             "src/read.cpp": "void CHolder::store(CSink *in)\n{\n\tm_pSink = in ? in : other();\n}\n"}
    options = {"functions": {"CHolder::store": ("src/read.cpp", 1, 4)}, "edges": [("main", "CHolder::store", "direct_call", 4)]} if known else {}
    assert counts(tmp_path, files=files, **options)[0] == whole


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

    main = "int main()\n{\n\tlisten();\n\tparse(current_sink(), packet == nullptr);\n}\n"
    state, found, shown = answers(tmp_path, "no", then=after(reason),
                                  files={"src/main.cpp": main, "src/first.cpp": "CPacket *packet = nullptr;\n",
                                         "src/parse.cpp": FILES["src/parse.cpp"].replace("->m_Size", " != nullptr"), "src/packet.cpp": ""})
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
    files = {"src/keep.cpp": "static void *kept;\n" + "".join(f"void {name}() {{ kept = worker; }}\n" for name in names)}
    functions = {**FUNCTIONS, **{name: ("src/keep.cpp", at, at) for at, name in enumerate(names, start=2)}}
    edges = [*THREAD_START, *((name, "worker", "address_taken", at) for at, name in enumerate(names, start=2))]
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
        tmp_path, "no", files={"src/readers.cpp": "".join(f"int {name}() {{ return 1; }}\n" for name in names)},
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
    *((path, f"{line}\n", [1]) for path, line in (
        ("tests/a.cpp", "do parse(packet); while(ok);"), ("tests/a.cpp", "again: parse(packet);"), ("tests/a.cpp", "default: parse(packet);"),
        ("tests/a.cpp", "CHECKED parse(packet);"), ("tests/a.cpp", "* parse(packet);"), ("tests/a.cpp", "if(not parse(packet)) stop();"),
        ("tests/a.cpp", "not parse(packet);"), ("tests/a.cpp", "\tparse,"), ("tests/a.cpp", 'int n = 0; use("parse");'),
        ("tests/a.cpp", "#define RUN parse(packet)"), ("tests/a.cpp", "#define API int parse(CPacket *packet);"),
        ("tests/a.cpp", "#define API int n; int parse(CPacket *packet);"), ("tests/a.cs", "await parse;"), ("tests/a.cpp", "int first(int), n = parse(packet);"),
        ("tests/a.go", "go parse(packet)"), ("tests/a.go", "defer parse(packet)"), ("tests/a.rs", "parse(packet)"),
        ("tests/a.cs", "await parse(packet);"), ("tests/a.lua", "parse(packet)"), ("tests/run.sh", "parse packet"),
        ("tests/CMakeLists.txt", "add_test(parse)"))),
    *((path, f"{line}\n", None) for path, line in (                             # clearly only declares it, or a comment
        ("tests/a.h", "extern int parse(CPacket *packet);"), ("tests/a.h", "static inline const int *parse(CPacket *packet);"),
        ("tests/a.h", "/* parse(packet) */ int n;"), ("tests/a.h", "class CParser { int parse(CPacket *packet); };"))),
    ("tests/parse_test.cpp", "int parse(CPacket *packet);\n", None),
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


@pytest.mark.parametrize(("text", "lines"), [
    ("#ifdef SERVER\nvoid serve()\n{\n\tparse(current_sink());\n}\n#endif\n", [4]),
    ("#if 0\nvoid serve() {}\n#else\nint n = parse(current_sink());\n#endif\n", [4]),
    ("#ifdef SERVER\nint parse(CPacket *packet);\n#endif\n", None),
    ("#ifndef SERVE_H\n#define SERVE_H\nint n = parse(current_sink());\n#endif\n", None)])      # only against reading it twice
def test_a_call_that_the_preprocessor_may_have_left_out_of_a_built_file_is_shown(tmp_path, text, lines):
    model = Model(lambda *_: "no")
    place = store(tmp_path / "a.sqlite", [HANDED_BACK[0], ("main", "parse", "direct_call", 4)], "current_sink", build_files=("src/serve.cpp",))
    judge(tmp_path, place, model, "parse", files={**FILES, "src/serve.cpp": text})
    finding = next(one for one, _ in reversed(model.shown) if one["question"] == "item")
    assert finding.get("named_outside_the_build") == (None if lines is None else [{"path": "src/serve.cpp", "lines": lines}])


def test_a_conditional_call_that_a_build_has_is_an_ordinary_caller(tmp_path):
    model = Model(lambda *_: "no")
    place = store(tmp_path / "a.sqlite", [HANDED_BACK[0], ("main", "serve", "direct_call", 4), ("serve", "parse", "direct_call", 4)], "current_sink",
                  {**FUNCTIONS, "serve": ("src/serve.cpp", 2, 5)})
    judge(tmp_path, place, model, "parse", files={**FILES, "src/serve.cpp": "#ifdef SERVER\nvoid serve()\n{\n\tparse(1);\n}\n#endif\n"})
    finding = next(one for one, _ in reversed(model.shown) if one["question"] == "item")
    assert "named_outside_the_build" not in finding


# -- the question about the item itself ------------------------------------------------------------------
@pytest.mark.parametrize(("missing", "then"), [(False, "no"), (True, "no"), (True, "yes"), (True, "cannot_tell")])
def test_a_no_about_an_item_does_not_count_when_a_step_to_it_lacked_evidence(tmp_path, missing, then):
    """It doesn't replace a no to the step that nobody could decide. A yes needs no such step."""
    source = SINK.replace("own_sink : shared_sink", "own_sink : m_pSink") if missing else SINK
    state, found, shown = answers(tmp_path, "no", files={"src/sink.cpp": source}, then=then)
    decision, = map(json.loads, (tmp_path / "decisions.jsonl").read_text().splitlines())
    item, (finding, _) = found["item"], shown["item"]
    assert verdict(found["hand_back"]) == (SHORT if missing else "no")
    assert state == {"yes": JUDGED, "no": KEPT if missing else ASIDE, "cannot_tell": KEPT}[then]
    assert (decision["reasons"][:1] == [SHORT]) == (missing and then != "yes")
    assert verdict(item) == (SHORT if missing and then == "no" else then) and len(item["looks"]) == (1 if missing else 2)
    assert (finding.get("about_open_steps"), [step["undecided_because_not_shown"] for step in finding["path"] if "undecided_because_not_shown" in step]) == (
        (reach_judgments.STEP_NOTE, [["m_pSink"]]) if missing else (None, []))


CHAIN = """\
const CSink *first()
{
	return current_sink();
}

const CSink *second()
{
	return first();
}

void run()
{
	g_entry(0);
}

void serve()
{
	use(current_sink());
	run();
}

void setup()
{
	set_entry(parse);
}

const CSink *above()
{
	return parse(run());
}
"""
IN_CHAIN = {"first": ("src/chain.cpp", 1, 4), "second": ("src/chain.cpp", 6, 9), "run": ("src/chain.cpp", 11, 14), "serve": ("src/chain.cpp", 16, 20),
            "setup": ("src/chain.cpp", 22, 25), "above": ("src/chain.cpp", 27, 30), "library": ("", 0, 0)}
SERVES = [("serve", "current_sink", "direct_call", 18), ("serve", "run", "direct_call", 19), ("main", "setup", "direct_call", 3)]
ROUTES = {
    "a second return": ([("first", "current_sink", "direct_call", 3), ("main", "first", "direct_call", 4), HANDED_BACK[1]], {}),
    "a third return": ([("first", "current_sink", "direct_call", 3), ("second", "first", "direct_call", 8), ("main", "second", "direct_call", 4),
                        HANDED_BACK[1]], {}),
    "a return of a called function": ([*SERVES[:2], ("run", "above", "input_returned", 13), ("above", "run", "direct_call", 29),
                                       ("main", "above", "direct_call", 3), HANDED_BACK[1]], {"starts": ("main", "serve")}),
    "pointer targets that the store lacks": ([*SERVES, ("setup", "parse", "address_taken", 24)], {
        "starts": ("main", "serve"), "gaps": [Gap("pointer_targets_missing")]}),
    "a call through an unknown pointer": ([*SERVES, ("setup", "parse", "address_taken", 24)], {
        "starts": ("main", "serve"), "unresolved": [Unresolved("run", "(*g_entry)", "src/chain.cpp", 13, "pointer", 1)]}),
    "a library that calls back": ([*SERVES, ("run", "library", "direct_call", 13), ("setup", "parse", "callback", 24)], {
        "starts": ("main", "serve"), "bodyless": ("library",)})}


@pytest.mark.parametrize("missing", [False, True])
@pytest.mark.parametrize("route", ROUTES)
def test_a_step_that_lacked_evidence_counts_for_everything_that_input_may_get_to_behind_it(tmp_path, route, missing):
    edges, options = ROUTES[route]
    files = {**FILES, "src/chain.cpp": CHAIN, **({"src/sink.cpp": SINK.replace("own_sink : shared_sink", "own_sink : m_pSink")} if missing else {})}
    place = store(tmp_path / "a.sqlite", edges, "current_sink", {**FUNCTIONS, **IN_CHAIN}, **options)
    decided, _, _ = judge(tmp_path, place, Model(lambda *_: "no"), "parse", "first" if edges[0][0] == "first" else "run", files=files)
    found = records(tmp_path)
    assert set(decided.values()) == {KEPT if missing else ASIDE} and verdict(found["hand_back"]) == (SHORT if missing else "no")


@pytest.mark.parametrize("missing", [False, True])
def test_the_caller_that_gets_input_back_is_behind_the_call_that_lacked_evidence(tmp_path, missing):
    """The input goes from the called function to its caller here, against the direction of the call."""
    edges = [("main", "current_sink", "virtual_call", 4), HANDED_BACK[1]]
    files = {**FILES, **({"src/main.cpp": FILES["src/main.cpp"].replace("(current_sink", "(m_pSource->current_sink")} if missing else {})}
    decided, _, _ = judge(tmp_path, store(tmp_path / "a.sqlite", edges, "current_sink"),
                          Model(lambda finding, *_: "yes" if finding["question"] == "hand_back" else "no"), "parse", files=files)
    assert verdict(records(tmp_path)["call"]) == (SHORT if missing else "no") and decided == {"parse": KEPT if missing else ASIDE}


def test_all_parts_about_an_item_are_asked_for_a_yes_when_a_no_does_not_count(tmp_path):
    files, functions = long_source(LONG)
    files["src/sink.cpp"] = SINK.replace("own_sink : shared_sink", "own_sink : m_pSink")
    model = Model(item_question(lambda _finding, lines, _count: "yes" if LONG in lines["src/parse.cpp"] else "no"))
    decided, _, _ = judge(tmp_path, store(tmp_path / "a.sqlite", HANDED_BACK, "current_sink", functions), model, "parse", files=files, room=64_000)
    looks = [len(part["looks"]) for part in records(tmp_path)["item"]["parts"]]
    assert decided == {"parse": JUDGED} and looks[:3] == [1, 1, 1]
