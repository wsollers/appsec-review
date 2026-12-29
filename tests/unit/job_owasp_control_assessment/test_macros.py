"""The macros behind a function are given as the possible definitions the reviewed builds hold, never as the one in force."""
from __future__ import annotations

import pytest

from appsec_review.owasp_workbench import c_subjects, macros, side_context, subject_selection
from appsec_review.owasp_workbench.evidence import redact
from appsec_review.owasp_workbench.macros import Macros

from .test_preprocessor import COMPLETE, LINUX, WINDOWS, build

MAIN = "app/main.cpp"
SWITCHED = """#pragma once
#ifdef QUIET_BUILD
#define REPORT_ERROR(...) do { (void)sizeof(note(__VA_ARGS__)); } while (0)
#else
#define REPORT_ERROR(...) \\
    ops::write(__FILE__, __LINE__, \\
               __VA_ARGS__)
#endif
"""
USE = '#include "report.h"\nvoid run(int id) {\n    REPORT_ERROR("failed", id);\n}\n'


def found(tmp_path, files, *, name="REPORT_ERROR", path=MAIN, builds=None, called=True, outside=None, **known):
    """The definitions of a macro, with one recorded build per name and its extra compiler options and files."""
    recorded = {label: build(tmp_path / label, host, {**files, **(own[0] if own else {})}, options=options,
                             outside=outside or {})
                for label, (host, options, *own) in (builds or {"main": (LINUX, "")}).items()}
    return Macros(recorded, **known).definitions(path, name, called=called)


def test_every_definition_is_given_with_its_conditions_and_none_as_the_one_in_force(tmp_path):
    entry = found(tmp_path, {MAIN: USE.replace("\n", "\r\n"), "app/report.h": SWITCHED.replace("\n", "\r\n")},
                  builds={"server": (LINUX, ""), "client": (WINDOWS, "-DQUIET_BUILD")})
    quiet, loud = entry["definitions"]
    assert loud == {"path": "app/report.h", "line": 5, "read_by": ["client", "server"],
                    "definition": "#define REPORT_ERROR(...) ops::write(__FILE__, __LINE__, __VA_ARGS__)",
                    "conditions": ["not (defined(QUIET_BUILD))"]}
    assert "sizeof" in quiet["definition"] and quiet["conditions"] == ["defined(QUIET_BUILD)"]
    assert entry["further_definitions"] == 0
    assert not {"no_definition_found_in", "list_may_be_incomplete"} & entry.keys()


def test_the_nearest_definitions_come_first_and_the_others_are_counted(tmp_path):
    line = "#define REPORT_ERROR(x) {}(x)\n".format
    files = {MAIN: USE + line("own"), "app/report.h": '#include "deep/far.h"\n' + line("direct"),
             "app/deep/far.h": line("behind"), "a/first.h": line("first"), "a/second.h": line("second"),
             "a/third.h": line("direct")}
    entry = found(tmp_path, files, builds={"main": (LINUX, "-DREPORT_ERROR=given")})
    assert [item["definition"].split()[-1] for item in entry["definitions"]] == ["own(x)", "direct(x)", "given", "behind(x)"]
    assert entry["definitions"][1]["same_text_elsewhere"] == 1
    assert entry["definitions"][2]["path"] == macros.COMMAND_LINE
    assert entry["further_definitions"] == 2


ONE = {MAIN: USE, "app/report.h": "#pragma once\n#define REPORT_ERROR(x) write(x)\n"}
GUARDED = {MAIN: USE, "app/report.h": (
    "// Reports\n#ifndef REPORT_H\n#define REPORT_H\n#define REPORT_ERROR(x) write(x)\n#endif  // REPORT_H\n")}


@pytest.mark.parametrize(("files", "options", "said"), [
    (ONE, "", {}),
    (GUARDED, "", {}),
    ({**ONE, "b/other.h": "#undef REPORT_ERROR\n"}, "", {"also_removed": True}),
    (ONE, "-UREPORT_ERROR", {"also_removed": True}),
    ({**ONE, "b/other.h": "#define REPORT_ERROR(x) write(x)\n"}, "", {}),
    ({**ONE, MAIN: '#include "gone.h"\n' + USE}, "", {"list_may_be_incomplete": [macros.NOT_RECORDED]}),
    ({**ONE, MAIN: '#ifdef OTHER\n#include "gone.h"\n#endif\n' + USE}, "", {}),
    ({**ONE, MAIN: "#include <cstdarg>\n" + USE}, "", {}),
    ({**ONE, MAIN: "#def\\\nine REPORT_ERROR(x) other(x)\n" + USE}, "",
     {"list_may_be_incomplete": [macros.NOT_READ]}),
    ({**ONE, "app/report.h": ONE["app/report.h"] + "#if OPEN\n#endif\n#endif\n"}, "",
     {"list_may_be_incomplete": [macros.NOT_READ]}),
], ids=["one", "guard", "undef", "removed", "twice", "missing", "off", "built-in", "split", "unnested"])
def test_a_single_definition_says_what_can_be_missing_and_never_that_it_is_the_only_one(tmp_path, files, options, said):
    entry = found(tmp_path, files, builds={"main": (LINUX, options)})
    assert entry["definitions"][0]["definition"] == "#define REPORT_ERROR(x) write(x)"
    assert "conditions" not in entry["definitions"][0]
    assert {key: value for key, value in entry.items()
            if key not in {"name", "definitions", "further_definitions", "other_meaning"}} == said


SAFE = '#include "safe.h"\nvoid run(char *d, const char *s) {\n    safe_copy(d, s);\n}\n'
COPY = "#define safe_copy(d, s) checked_copy(d, sizeof(d), s)\n"


@pytest.mark.parametrize(("files", "builds", "said"), [
    ({MAIN: SAFE}, {"dbg": (LINUX, "", {"app/safe.h": COPY}), "rel": (LINUX, "", {"app/safe.h": "\n"})},
     {"no_definition_found_in": ["rel"], "read_by": ["dbg"]}),
    ({MAIN: SAFE, "app/safe.h": "#ifdef CHECKED\n" + COPY + "#endif\n"}, {"dbg": (LINUX, "-DCHECKED"), "rel": (LINUX, "")},
     {"read_by": ["dbg", "rel"], "conditions": ["defined(CHECKED)"]}),
    ({MAIN: SAFE, "app/safe.h": "\n"}, {"dbg": (LINUX, "-Dsafe_copy=checked_copy"), "rel": (LINUX, "")},
     {"no_definition_found_in": ["rel"], "read_by": ["dbg"], "path": macros.COMMAND_LINE}),
    ({MAIN: SAFE + COPY, "app/safe.h": "\n"}, {"rel": (LINUX, "")}, {"path": MAIN, "line": 5, "read_by": ["rel"]}),
    ({MAIN: SAFE, "app/safe.h": "\n", "app/other.h": COPY}, {"rel": (LINUX, "")},
     {"path": "app/other.h", "read_by": ["rel"], "no_include_found_in": ["rel"]}),
], ids=["other-header", "condition", "command-line", "below", "other-source"])
def test_what_speaks_against_a_single_definition_is_said(tmp_path, files, builds, said):
    entry = found(tmp_path, files, name="safe_copy", builds=builds)
    item, = entry["definitions"]
    shown = {**item, **{key: entry[key] for key in ("no_definition_found_in",) if key in entry}}
    assert {key: shown.get(key) for key in (*said, "no_definition_found_in", "no_include_found_in")} == {
        "no_definition_found_in": None, "no_include_found_in": None, **said}
    assert "only_definition_found" not in entry


@pytest.mark.parametrize(("declared", "meaning"), [
    ("void write(int);\n", "none found"),
    ("void safe_copy(char *d, const char *s);\n", {"path": "app/copy.h", "line": 1}),
    ("// safe_copy(d, s);\n\nchar *safe_copy(char *d,\n  const char *s) {\n  return d;\n}\n", {"path": "app/copy.h", "line": 3}),
    ("namespace ops {\nstd::vector<int> safe_copy(int n);\n}\n", {"path": "app/copy.h", "line": 2}),
    ("enum Way { kFast, safe_copy = 3 };\n", {"path": "app/copy.h", "line": 1}),
    ("void other(char *d) {\n  if (d) return safe_copy(d, d);\n  else safe_copy(d, 0);\n  log(\"int safe_copy(\");\n}\n", "none found"),
    ("#ifndef safe_copy\n#define other(x) int safe_copy(x)\n#endif\n", "none found"),
], ids=["macro-only", "function", "pointer", "template", "enumerator", "uses", "directives"])
def test_a_name_that_is_also_declared_is_told_from_one_that_only_a_macro_has(tmp_path, declared, meaning):
    files = {MAIN: SAFE, "app/safe.h": COPY, "app/copy.h": declared}
    entry = found(tmp_path, files, name="safe_copy", paths=files, read=files.get)
    assert entry["other_meaning"] == meaning
    unread = found(tmp_path / "unread", files, name="safe_copy", paths=[*files, "app/gone.h"], read=files.get)
    assert unread["other_meaning"] == (meaning if isinstance(meaning, dict) else "only a hint: none found, and 1 files could not be read")


def test_the_rule_asks_for_an_answer_that_also_holds_without_the_macro():
    rule = side_context.rule([{"kind": macros.MACRO}])
    assert "no macro on that line, but an ordinary function or variable" in rule
    assert "Only a `macro_expansion` that establishes the definition for a build takes the place of this" in rule
    assert "never by itself a reason for `satisfied`" in rule


@pytest.mark.parametrize("header", [
    "#ifndef NO_LOG\n#define NO_LOG\n#define REPORT_ERROR(x) write(x)\n#endif\nint more;\n",
    "int more;\n#ifndef NO_LOG\n#define NO_LOG\n#define REPORT_ERROR(x) write(x)\n#endif\n",
], ids=["code-after", "code-before"])
def test_a_switch_that_looks_like_an_include_guard_is_shown(tmp_path, header):
    entry = found(tmp_path, {MAIN: USE, "app/report.h": header})
    assert entry["definitions"][0]["conditions"] == ["!defined(NO_LOG)"]


@pytest.mark.parametrize(("options", "other"), [("-DNO_LOG", ""), ("", "#define NO_LOG\n"), ("-UNO_LOG", "")])
def test_a_whole_file_switch_that_something_else_sets_is_shown(tmp_path, options, other):
    header = "#ifndef NO_LOG\n#define NO_LOG\n#define REPORT_ERROR(x) write(x)\n#endif\n"
    entry = found(tmp_path, {MAIN: USE, "app/report.h": header, "app/other.h": other}, builds={"main": (LINUX, options)})
    assert entry["definitions"][0]["conditions"] == ["!defined(NO_LOG)"]


def test_macros_behind_too_many_others_are_named_and_not_dropped(tmp_path, monkeypatch):
    chain = "".join(f"#define STEP_{number}(x) STEP_{number + 1}(x)\n" for number in range(macros.MAX_LEVELS + 2))
    known = Macros({"main": build(tmp_path, LINUX, {MAIN: chain})})
    used = macros._used(known, MAIN, "STEP_0(1);")
    *followed, last = used.items()
    assert [name for name, _ in followed] == [f"STEP_{number}" for number in range(macros.MAX_LEVELS)]
    assert all(entry["definitions"] for _, entry in followed)
    assert last[0] == f"STEP_{macros.MAX_LEVELS}"
    assert (last[1]["definitions"], last[1]["further_definitions"], last[1]["not_followed"]) == ([], 1, True)
    monkeypatch.setattr(macros, "MAX_NAMES", 1)
    many = macros._used(known, MAIN, "STEP_0(STEP_3(1));")
    assert {name: entry.get("not_followed", False) for name, entry in many.items()} == {
        "STEP_0": False, "STEP_1": True, "STEP_3": True}


MAYBE = '#if __has_include("gone.h")\n#include "gone.h"\n#endif\n'


@pytest.mark.parametrize(("main", "stopped", "missing"), [
    (MAYBE, 0, False), (MAYBE, 1, True), (MAYBE, None, True),
    ('#ifndef MAIN_H\n#define MAIN_H\n#include "gone.h"\n#endif\n', 0, True),
], ids=["not-opened", "a-run-stopped", "not-counted", "include-guard"])
def test_a_file_missing_behind_a_condition_was_not_read_when_no_compiler_run_stopped(tmp_path, main, stopped, missing):
    files = {**ONE, "app/other.h": main, MAIN: '#include "other.h"\n' + USE}
    recorded = build(tmp_path, LINUX, files, extraction={**COMPLETE, "logs_with_failures": stopped})
    entry = Macros({"main": recorded}).definitions(MAIN, "REPORT_ERROR")
    assert entry.get("list_may_be_incomplete") == ([macros.NOT_RECORDED] if missing else None)


def test_the_guard_that_defines_the_name_itself_stays_a_condition(tmp_path):
    entry = found(tmp_path, {MAIN: USE, "app/report.h": "#ifndef REPORT_ERROR\n#define REPORT_ERROR(x) quiet(x)\n#endif\n"})
    assert entry["definitions"][0]["conditions"] == ["!defined(REPORT_ERROR)"]


def test_a_build_without_records_and_a_definition_in_a_build_that_did_not_read_the_file_are_said(tmp_path):
    builds = {"server": (LINUX, ""), "tool": (LINUX, "", {"x/tool.h": "#define REPORT_ERROR(x) tool(x)\n"})}
    entry = found(tmp_path, {}, builds={"server": (LINUX, "", ONE), "tool": (LINUX, "", {
        "tool.cpp": "int a;\n", "x/tool.h": "#define REPORT_ERROR(x) tool(x)\n"})}, unrecorded=1)
    assert [item["read_by"] for item in entry["definitions"]] == [["server"]]
    assert entry["in_other_builds"] == 1
    assert entry["list_may_be_incomplete"] == [macros.NO_RECORDS.format(1)]
    assert len(found(tmp_path / "all", ONE, builds=builds)["definitions"]) == 2


def test_text_from_outside_the_reviewed_source_is_never_given(tmp_path):
    files = {**ONE, "vendor/log.h": "#if SECRET_SWITCH\n#define REPORT_ERROR(x) vendor(x)\n#endif\n"}
    entry = found(tmp_path, files, accepted=[MAIN, "app/report.h"], outside={
        "usr/include/log.h": "#if HIDDEN_SWITCH\n#define REPORT_ERROR(x) system_log(x)\n#endif\n"})
    own, vendor, outside = entry["definitions"]
    assert own["definition"] == "#define REPORT_ERROR(x) write(x)"
    assert vendor == {"path": "vendor/log.h", "line": 2, "note": macros.NOT_GIVEN["file"], "read_by": ["main"],
                      "no_include_found_in": ["main"]}
    assert outside == {"note": macros.NOT_GIVEN["outside"], "read_by": ["main"]}


def test_a_file_that_no_build_read_gets_the_definition_with_that_said(tmp_path):
    files = {"tool/other.cpp": USE, "tool/report.h": "#define REPORT_ERROR(x) write(x)\n"}
    entry = found(tmp_path, {MAIN: "int unrelated;\n"}, path="tool/other.cpp", paths=files, read=files.get)
    item, = entry["definitions"]
    assert item["definition"] == "#define REPORT_ERROR(x) write(x)" and "read_by" not in item
    assert entry["list_may_be_incomplete"] == [macros.NO_BUILD]


def test_a_macro_with_arguments_is_no_definition_of_a_plain_name(tmp_path):
    files = {MAIN: "#define SIZE(x) sizeof(x)\nint a = SIZE;\n"}
    assert found(tmp_path / "a", files, name="SIZE")["definitions"]
    assert found(tmp_path / "b", files, name="SIZE", called=False) is None
    files[MAIN] = "#define SIZE 4\n" + files[MAIN]
    entry = found(tmp_path / "c", files, name="SIZE", called=False)
    assert [item["definition"] for item in entry["definitions"]] == ["#define SIZE 4"]


def test_a_command_line_macro_with_arguments_is_named_without_its_text(tmp_path):
    entry = found(tmp_path, {MAIN: USE}, builds={"main": (LINUX, "'-DREPORT_ERROR(x)=write(x)'")})
    assert entry["definitions"] == [
        {"path": macros.COMMAND_LINE, "note": macros.NOT_GIVEN["arguments"], "read_by": ["main"]}]


LOGGER = """#include "logger.h"
void Sink::write(const char* file, int line, const char* text) {
    Entry entry{file, line, text};
    entry.time = clock_now();
    store(entry);
}
"""


def evidence(path, text):
    source = subject_selection.parse_subjects(text, language=c_subjects.LANGUAGE)
    return [{"evidence_id": f"ev{number}", "excerpt": "\n".join(text.splitlines()[item.first - 1:item.last]),
             "reference": {"locator": {"path": path, "lines": [item.first, item.last]}},
             "source_subject": {**item.record(), "language": c_subjects.LANGUAGE}}
            for number, item in enumerate(source) if item.kind == "function"]


class Read:
    def __init__(self, path, text):
        self.path, self.lines = path, text.splitlines()
        self.subjects = subject_selection.parse_subjects(text, language=c_subjects.LANGUAGE)


def test_a_log_macro_leads_to_the_function_that_adds_the_time(tmp_path):
    files = {MAIN: USE.replace("REPORT_ERROR", "LOG_ERROR"), "app/report.h": (
        '#include "logger.h"\n#define LOG_ERROR(...) LOG_AT(kError, __VA_ARGS__)\n'
        "#define LOG_AT(level, ...) sink<Level<level>>().write(__FILE__, __LINE__, __VA_ARGS__)\n"),
        "app/logger.h": "struct Sink { void write(const char*, int, const char*); };\n", "app/logger.cpp": LOGGER}
    known = Macros({"main": build(tmp_path, LINUX, files, sources=(MAIN, "app/logger.cpp"))}, paths=files)
    record, = evidence(MAIN, files[MAIN])
    table = macros.table(known, [record], source=lambda path: Read(path, files[path]) if path in files else None)
    entries = macros.of_log_lines(table, record, most=6000)
    assert [(entry["kind"], entry["name"]) for entry in entries] == [
        ("macro", "LOG_ERROR"), ("macro", "LOG_AT"), ("macro_function", "Sink::write")]
    assert "entry.time = clock_now();" in entries[-1]["text"]
    first, *others = macros.of_log_lines(table, record, most=100)
    assert first == entries[0]
    assert (others[0]["definitions"], others[0]["further_definitions"]) == ([], 1)
    assert others[1]["text"] == side_context.NO_ROOM and others[1]["path"] == "app/logger.cpp"


def test_a_function_without_macros_adds_nothing_to_the_table(tmp_path):
    text = "int run(int id) {\n    return id;\n}\n"
    known = Macros({"main": build(tmp_path, LINUX, {MAIN: text})})
    assert macros.table(known, evidence(MAIN, text), source=lambda _: None) == {
        "entries": {}, "used": {}, "behind": {}}


def test_a_value_that_a_small_logging_function_gives_goes_along_from_the_right_class(tmp_path):
    getter = "std::string {0}::LogLabel() const {{\n    return {1};\n}}\n"
    files = {MAIN: ("void run(const Account &account, Session *session) {\n"
                    "    LOG_ERROR(\"failed\",\n              account.LogLabel(), account.id());\n"
                    "    session->LogLabel();\n    LOG_WARN(other().LogLabel());\n}\n"),
             "lib/account.cpp": getter.format("Account", "m_name"), "lib/session.cpp": getter.format("Session", "m_id")}
    known = Macros({"main": build(tmp_path, LINUX, files)}, paths=files, read=files.get)

    def helpers(text):
        record, = evidence(MAIN, text)
        table = macros.table(known, [record], source=lambda path: Read(path, files[path]) if path in files else None)
        return [(entry["name"], entry.get("ambiguous")) for entry in macros.of_log_lines(table, record, most=6000)
                if entry["kind"] == "log_helper"]

    assert helpers(files[MAIN].replace("    LOG_WARN(other().LogLabel());\n", "")) == [
        ("Account::LogLabel", None)]
    assert helpers(files[MAIN]) == [("Account::LogLabel", None), ("Session::LogLabel", True)]


def test_a_logging_function_with_a_long_or_an_empty_namesake_is_ambiguous(tmp_path):
    long = "std::string LogLabel() {\n" + "    step();\n" * 30 + "    return name;\n}\n"
    files = {MAIN: 'void run() {\n    LOG_ERROR("failed", LogLabel());\n}\n',
             "lib/a.cpp": "std::string LogLabel() {\n    return name();\n}\n"}
    for other, ambiguous in ((None, None), (long, True), ("void LogLabel() {}\n", True)):
        every = {**files, **({"lib/b.cpp": other} if other else {})}
        known = Macros({"main": build(tmp_path / str(len(other or "")), LINUX, every)}, paths=every, read=every.get)
        record, = evidence(MAIN, files[MAIN])
        table = macros.table(known, [record], source=lambda path: Read(path, every[path]) if path in every else None)
        helper, = [entry for entry in table["entries"].values() if entry["kind"] == "log_helper"]
        assert (helper["path"], helper.get("ambiguous")) == ("lib/a.cpp", ambiguous)


PARCEL = {
    "lib/parcel.h": ("class Parcel {\npublic:\n    const Fields &QFields() const { return m_fields; }\n"
                     "    int Size() const { return m_size; }\nprivate:\n    Fields m_fields;\n    int m_size;\n};\n"),
    "lib/parcel.cpp": ("void Parcel::Refresh(const Owner &owner) {\n    m_size = 1;\n    m_fields.Clear();\n"
                       "    m_fields.AddString(\"owner\",\n                       owner.name());\n"
                       "    if (owner.vip())\n        m_fields[\"vip\"] = \"yes\";\n"
                       "    m_fields.Add(\"password\", \"hunter2abc\");\n    LOG_INFO(\"fresh\", m_fields);\n}\n"
                       "void Other::Fill() {\n    m_fields.Add(\"other\", 1);\n}\n"),
}


def logged_objects(tmp_path, files, path=MAIN):
    known = Macros({"main": build(tmp_path, LINUX, files)}, paths=files, read=files.get)
    table = macros.table(known, evidence(path, files[path]), source=lambda at: Read(at, files[at]) if at in files else None,
                         hide=lambda text: redact(text)[0])
    return [[table["entries"][key] for key in keys] for keys in table.get("objects", {}).values()]


@pytest.mark.parametrize("line", (
    '    LOG_INFO("sent", parcel.QFields());\n',
    '    const auto &fields = parcel.QFields();\n    LOG_INFO("sent",\n             fields);\n'))
def test_what_an_object_that_a_log_line_passes_on_holds_goes_along(tmp_path, line):
    main = "void run(const Parcel &parcel) {\n    use(parcel.Size());\n" + line + "}\n"
    (entry,), = logged_objects(tmp_path, {MAIN: main, **PARCEL})
    assert (entry["kind"], entry["name"], "ambiguous" in entry) == ("logged_object", "Parcel::QFields", False)
    declared, owner, vip, secret = entry["text"].split("\n")
    assert declared == "lib/parcel.h:6: Fields m_fields;"
    assert owner == 'lib/parcel.cpp:4: m_fields.AddString("owner", owner.name());'
    assert vip == 'lib/parcel.cpp:7: m_fields["vip"] = "yes";'
    assert secret.startswith("lib/parcel.cpp:8: ") and "hunter2abc" not in secret


def test_an_object_of_the_logging_class_itself_goes_along_too(tmp_path):
    (entry,), = logged_objects(tmp_path, PARCEL, "lib/parcel.cpp")
    assert entry["name"] == "m_fields" and "other" not in entry["text"].replace("owner", "")


def test_a_logged_value_that_nothing_fills_is_no_object_and_two_classes_are_ambiguous(tmp_path):
    main = 'void run() {\n    LOG_INFO("sent", current().Size());\n}\n'
    assert logged_objects(tmp_path / "a", {MAIN: main, **PARCEL}) == []
    second = {path.replace("parcel", "crate"): text.replace("Parcel", "Crate") for path, text in PARCEL.items()}
    found, = logged_objects(tmp_path / "b", {MAIN: main.replace("Size", "QFields"), **PARCEL, **second})
    assert [(entry["path"], entry["ambiguous"]) for entry in found] == [("lib/crate.h", True), ("lib/parcel.h", True)]


def test_a_credential_is_hidden_before_a_definition_is_cut(tmp_path):
    secret = "hunter2abc"
    padding = "x" * (macros.MAX_TEXT - len('#define LONG "" "password=') - len(secret) // 2)
    files = {MAIN: f'#define API_KEY "{"b" * 700}{secret}"\n#define LONG "{padding}" "password={secret}"\n'
                   "const char *run() {\n    return API_KEY LONG;\n}\n"}
    known = Macros({"main": build(tmp_path, LINUX, files)})
    table = macros.table(known, evidence(MAIN, files[MAIN]), source=lambda _: None,
                         hide=lambda text: redact(text)[0])
    first, second = sorted(item["definition"] for entry in table["entries"].values() for item in entry["definitions"])
    assert first == '#define API_KEY "<redacted:710 chars>"'
    assert "hunter" not in second and len(second) <= macros.MAX_TEXT + 4


def test_the_headers_a_file_includes_come_nearest_first_with_the_source_beside_them(tmp_path):
    files = {MAIN: '#include "report.h"\nint main() { return 0; }\n', "app/report.h": '#include "sizes.h"\n',
             "app/sizes.h": "#define ROWS 4\n", "app/report.cpp": "int rows;\n", "app/other.h": "\n"}
    recorded = {"main": build(tmp_path, LINUX, files)}
    assert Macros(recorded, paths=files).included(MAIN) == ["app/report.h", "app/report.cpp", "app/sizes.h"]
    assert Macros(recorded, paths=files).included("app/unknown.cpp") == []


def test_only_the_source_of_a_platform_that_a_build_compiled_is_beside_a_header(tmp_path):
    files = {MAIN: '#include "report.h"\nint run() { return report(); }\n', "app/report.h": "int report();\n",
             "app/one/report.cpp": "int report() { return 1; }\n", "app/two/report.cpp": "int report() { return 2; }\n"}
    read = {path: files[path] for path in (MAIN, "app/report.h")}
    second = {**read, "app/two/report.cpp": files["app/two/report.cpp"]}
    compiled = Macros({"main": build(tmp_path / "a", LINUX, second, sources=(MAIN, "app/two/report.cpp"))}, paths=files)
    unknown = Macros({"main": build(tmp_path / "b", LINUX, read, sources=(MAIN,))}, paths=files)

    assert compiled.included(MAIN) == ["app/report.h", "app/two/report.cpp"]
    assert unknown.included(MAIN) == ["app/report.h", "app/one/report.cpp", "app/two/report.cpp"]


def test_only_a_macro_the_lines_can_use_is_followed(tmp_path):
    """The words of the language are no macros, and one that needs arguments is used only where it has some."""
    text = ("#define const\n#define new DEBUG_NEW\n#define WRITE(x) put(x)\n#define LEVEL(x) x\n#define ALIAS WRITE\n"
            "#define LIMIT 4\nvoid run() {\n    const int size = LIMIT;\n    ALIAS(new int(LEVEL));\n}\n")
    table = macros.table(Macros({"main": build(tmp_path, LINUX, {MAIN: text})}), evidence(MAIN, text), source=lambda _: None)
    assert list(table["used"]["ev0"]) == ["LIMIT", "ALIAS", "WRITE"]


SAFER = "#define copy_it(d, s) safe_copy(d, s, sizeof(d))\n"
RUN = '#include "safe.h"\nvoid run(char *d, const char *s) {\n    copy_it(d, s);\n}\n'
CHECKED = {MAIN: '#include "hook.h"\n' + RUN, "app/safe.h": f"#ifdef CHECKED\n{SAFER}#endif\n"}


@pytest.mark.parametrize(("declared", "line"), [
    ("extern void (*copy_it)(char*, const char*);\n", 1),
    ("void (copy_it)(char*, const char*);\n", 1),
    ("int (Store::*copy_it)(int);\n", 1),
    ("static void (__stdcall *copy_it)(int);\n", 1),
    ("void (*copy_it[4])(int);\n", 1),
    ("int a, copy_it;\n", 1),
    ("int a = f(1, 2),\n    *copy_it = 0;\n", 2),
    ("std::function<void(int)> copy_it;\n", 1),
    ("std::map<int, std::vector<char>> copy_it;\n", 1),
    ("struct S {\n    int a;\n} copy_it;\n", 3),
    ("struct {\n    void (*f)(int);\n} first, copy_it;\n", 3),
    ("decltype(copy) copy_it;\n", 1),
], ids=["pointer", "parenthesised", "member-pointer", "convention", "pointers", "comma", "initialised", "template",
        "nested-template", "after-body", "after-body-comma", "decltype"])
@pytest.mark.parametrize("suffix", ["h", "inc"])
def test_every_form_of_declaration_that_can_stand_for_a_call_is_searched(tmp_path, declared, line, suffix):
    files = {**CHECKED, f"app/hook.{suffix}": declared}
    assert found(tmp_path, files, name="copy_it", paths=files, read=files.get)["other_meaning"] == {
        "path": f"app/hook.{suffix}", "line": line}


@pytest.mark.parametrize("text", [
    "void run(int a) {\n    if (a) {\n    }\n    copy_it;\n    write(a, copy_it);\n    return a, copy_it;\n}\n",
    "int a[] = { 1, copy_it };\nint b[][2] = { {1, 2}, copy_it };\n",
    "bool c = a < b && d > copy_it;\n",
    "int a = b(1,\n    copy_it), c;\n",
], ids=["statements", "values", "comparison", "argument"])
def test_a_use_of_the_name_is_not_taken_for_a_declaration(tmp_path, text):
    files = {MAIN: RUN, "app/safe.h": SAFER, "app/use.cpp": text}
    assert found(tmp_path, files, name="copy_it", paths=files, read=files.get)["other_meaning"] == macros.NONE_FOUND


BOTH = {"dbg": (LINUX, "-DCHECKED"), "rel": (LINUX, "")}


@pytest.mark.parametrize(("files", "builds"), [
    (CHECKED, None),
    ({**CHECKED, "app/hook.h": "DECLARE_HOOK(copy_it);\n"}, None),
    ({MAIN: "#ifdef CHECKED\n" + RUN.replace("\n", "\n#endif\n", 1), "app/safe.h": SAFER}, None),
    ({MAIN: '#include "all.h"\n' + RUN.split("\n", 1)[1], "app/all.h": '#if CHECKED\n#include "safe.h"\n#endif\n',
      "app/safe.h": SAFER}, None),
    ({MAIN: RUN.split("\n", 1)[1] + '#include "safe.h"\n', "app/safe.h": SAFER}, None),
    ({MAIN: RUN.split("\n", 1)[1] + SAFER}, None),
    ({MAIN: RUN.split("\n", 1)[1], "app/other.cpp": SAFER}, None),
    ({MAIN: RUN, "app/safe.h": "\n"}, {"dbg": (LINUX, "'-Dcopy_it(d,s)=safe_copy(d,s)'"), "rel": (LINUX, "")}),
    ({MAIN: RUN, "app/safe.h": SAFER}, {"dbg": (LINUX, ""), "rel": (LINUX, "", {"app/safe.h": "\n"})}),
    ({MAIN: RUN, "app/safe.h": f"#ifdef CHECKED\n{SAFER}#else\n#define copy_it(d, s) d = s\n#endif\n"}, BOTH),
    ({MAIN: '#include "gone.h"\n' + RUN, "app/safe.h": SAFER}, None),
    ({MAIN: RUN, "app/safe.h": SAFER, "b/other.h": "#undef copy_it\n"}, None),
], ids=["condition", "declared-by-a-macro", "conditional-include", "include-behind", "included-below", "defined-below",
        "elsewhere", "one-command-line", "one-build", "two-conditions", "missing-include", "removed"])
def test_none_found_is_only_a_hint_when_the_macro_can_be_absent_at_the_use(tmp_path, files, builds):
    entry = found(tmp_path, files, name="copy_it", builds=builds, paths=files, read=files.get)
    assert entry["other_meaning"] == macros.ONLY_A_HINT


@pytest.mark.parametrize(("files", "builds"), [
    ({MAIN: RUN, "app/safe.h": SAFER}, BOTH),
    ({MAIN: RUN, "app/safe.h": f"#ifndef SAFE_H\n#define SAFE_H\n{SAFER}#endif\n"}, None),
    ({MAIN: '#include "all.h"\n' + RUN.split("\n", 1)[1], "app/all.h": '#pragma once\n#include "safe.h"\n',
      "app/safe.h": SAFER}, None),
    ({MAIN: "// copy_it(d, s)\n" + SAFER + RUN.split("\n", 1)[1]}, None),
    ({MAIN: RUN, "app/safe.h": "\n"}, {"main": (LINUX, "'-Dcopy_it(d,s)=safe_copy(d,s)'")}),
], ids=["included", "guarded", "behind", "same-file", "command-line"])
def test_none_found_is_said_where_every_definition_is_read_before_the_use(tmp_path, files, builds):
    entry = found(tmp_path, files, name="copy_it", builds=builds, paths=files, read=files.get)
    assert entry["other_meaning"] == macros.NONE_FOUND


@pytest.mark.parametrize(("include", "outside", "meaning"), [
    ("<safe.h>", {}, macros.NONE_FOUND),
    ("<safe.h>", {"opt/sdk/safe.h": "int a;\n"}, macros.ONLY_A_HINT),
    ('"base/safe.h"', {"opt/sdk/base/safe.h": "int a;\n"}, macros.ONLY_A_HINT),
    ('"safe.h"', {"opt/sdk/safe.h": "int a;\n"}, macros.NONE_FOUND),
], ids=["only-one", "also-outside", "folder-also-outside", "beside"])
def test_an_include_that_can_mean_a_file_outside_is_not_certain(tmp_path, include, outside, meaning):
    folder = {"<safe.h>": "lib/", "\"base/safe.h\"": "lib/base/"}.get(include, "app/")
    files = {MAIN: f"#include {include}\n" + RUN.split("\n", 1)[1], f"{folder}safe.h": SAFER}
    entry = found(tmp_path, files, name="copy_it", paths=files, read=files.get, outside=outside)
    assert entry["other_meaning"] == meaning


def test_the_next_file_of_a_name_is_never_certain(tmp_path):
    files = {MAIN: '#include "all.h"\n' + RUN.split("\n", 1)[1], "app/all.h": '#include_next "safe.h"\n', "lib/safe.h": SAFER}
    entry = found(tmp_path, files, name="copy_it", paths=files, read=files.get)
    # Its definition is still named, but nothing shows that this include leads there.
    assert entry["other_meaning"] == macros.ONLY_A_HINT and [item["path"] for item in entry["definitions"]] == ["lib/safe.h"]


def test_the_next_file_of_a_name_is_not_the_file_itself(tmp_path):
    files = {"tool/m.cpp": '#include "all.h"\n' + RUN.split("\n", 1)[1], "tool/all.h": "#include_next <all.h>\n", "lib/all.h": SAFER}
    # No build read the tool.
    entry = found(tmp_path, {MAIN: "int unrelated;\n"}, path="tool/m.cpp", name="copy_it", paths=files, read=files.get)
    assert [item["path"] for item in entry["definitions"]] == ["lib/all.h"]
    assert entry["other_meaning"] == macros.ONLY_A_HINT


@pytest.mark.parametrize("saved", ['#pragma push_macro("copy_it")', '__pragma(pop_macro("copy_it"))',
                                   '_Pragma("pop_macro(\\"copy_it\\")")'])
def test_a_macro_that_is_saved_or_brought_back_counts_as_removed(tmp_path, saved):
    files = {MAIN: RUN, "app/safe.h": f"// {saved}\n{SAFER}"}
    entry = found(tmp_path / "comment", files, name="copy_it", paths=files, read=files.get)
    assert entry["other_meaning"] == macros.NONE_FOUND and "also_removed" not in entry
    files["app/safe.h"] = f"{SAFER}{saved}\n"
    entry = found(tmp_path / "used", files, name="copy_it", paths=files, read=files.get)
    assert entry["other_meaning"] == macros.ONLY_A_HINT and entry["also_removed"]


def test_the_rule_drops_the_proof_only_for_exactly_none_found():
    rule = side_context.rule([{"kind": macros.MACRO}])
    assert "Only where it is exactly `none found`" in rule and "starts with `only a hint`" in rule
    assert macros.ONLY_A_HINT.startswith("only a hint")


def test_a_file_with_many_macros_is_read_once_for_all_of_them(tmp_path, monkeypatch):
    files = {MAIN: RUN, "app/safe.h": "#ifndef SAFE_H\n#define SAFE_H\n" + SAFER + "".join(
        f"#define LIMIT_{number} {number}\n" for number in range(300)) + "#endif\n"}
    known = Macros({"main": build(tmp_path, LINUX, files)}, paths=files, read=files.get)
    looked, match = [], macros._DEFINE
    monkeypatch.setattr(macros, "_DEFINE", type("Counted", (), {
        "match": staticmethod(lambda text: looked.append(text) or match.match(text))}))
    index = known.index({"app/safe.h"})
    assert len(index) >= 302 and index["LIMIT_7"]["definitions"][0]["definition"] == "#define LIMIT_7 7"
    assert len(looked) < 3 * 303


def test_the_credentials_of_a_long_function_are_hidden_before_lines_are_left_out():
    key = ["-----BEGIN PRIVATE KEY-----", *["hunter2abchunter2abc"] * 30, "-----END PRIVATE KEY-----"]
    lines = ["void run() {", *key, *[f"    step({number});" for number in range(100)], "}"]
    for shift in range(40):
        text = side_context.excerpt([*["// x"] * shift, *lines], 1, len(lines) + shift, 70,
                                    hide=lambda text: redact(text)[0])
        assert "hunter" not in text and "not shown" in text
