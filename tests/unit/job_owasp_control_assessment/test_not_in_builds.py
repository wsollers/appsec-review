"""Nobody is asked about code that no reviewed build contains; it is a counted gap, never a clean result."""
from __future__ import annotations

from dataclasses import replace
from types import SimpleNamespace

import pytest

from appsec_review.inference.wire_codec import WireCodec, _encode_owasp_prompt
from appsec_review.jobs.job_owasp_control_assessment.build_files import accepted_build_files
from appsec_review.owasp_workbench import evidence
from appsec_review.owasp_workbench.build_files import BuildFiles
from appsec_review.owasp_workbench.obligations import PROCEDURES, instantiate, subjects
from appsec_review.owasp_workbench.preprocessor import Build, Compilation, ReadFile, SwitchedOff, pack
from appsec_review.runtime.artifacts import resolve_artifact_inputs
from tests.fixtures.graph.job.builder import SYNTHETIC, SYNTHETIC_PATH, stage_run

from .test_preprocessor import LINUX, build

READS = "int {name}(int s, char *b) {{\n  return recv(s, b, 8, 0);\n}}\n"
MIXED = """int receive_part(int s, char *b) {
  int n = recv(s, b, 8, 0);
#ifdef TRACE_TOOL
  n = recv(s, b, 4096, 0);

#endif
  return n;
}
#ifdef TRACE_TOOL
int receive_trace(int s, char *b) {
  return recv(s, b, 8, 0);
}
#endif
int only_traced(int s, char *b) {
#ifdef TRACE_TOOL
  return recv(s, b, 8, 0);
#endif
  return 0;
}
"""


def builds(texts, *others, left_out=(), folders=("src",)):
    """Reviewed builds that read ``texts``; each of ``others`` is one more build's macros."""
    recorded = []
    for defines in ({}, *others):
        files, sites = [], {}
        for path, text in texts.items():
            packed, names, *_ = pack(text)
            for name in names:
                sites.setdefault(name, []).append(len(files))
            files.append(ReadFile(path, packed))
        recorded.append(Build([Compilation(defines, frozenset(), "windows", None, False)],
                              {path: [0] for path in texts if path.endswith(".c")}, files, sites, frozenset(),
                              folds_case=False))
    return BuildFiles({"server": frozenset(texts)}, frozenset(left_out), left_out=frozenset(left_out),
                      planned_folders=frozenset(folders), switched_off=SwitchedOff(recorded))


@pytest.fixture
def collect(accepted, settings):
    def run(sources, recorded):
        boundary = accepted(sources, languages=dict.fromkeys(sources, "C/C++"))
        return evidence.component_evidence(boundary.resolver, "api", boundary.files,
                                           replace(settings, max_evidence_per_component=20), builds=recorded)
    return run


def names(items):
    return [item["source_subject"]["name"] for item in items]


def _asks(rule, items):
    row = {"row_id": "row", "control_identity": f"{rule.family}:{rule.version}:{rule.control}", "component_id": "api",
           "run_id": "unit-run", "target_id": "target-sha256:" + "1" * 64, "evidence_mode": rule.evidence_mode}
    control = {"family": rule.family, "version": rule.version, "id": rule.control, "text": rule.control_text}
    return {item["subject"]["name"] for item in instantiate(control, row, items, max_subjects=20)
            if item["supported"]}


def test_a_file_in_no_reviewed_build_is_a_counted_gap_and_one_read_through_another_file_is_kept(collect):
    sources = {"src/built.c": READS.format(name="built"), "src/part.inl": READS.format(name="part"),
               "src/old.c": READS.format(name="old"), "src/old.inl": READS.format(name="old_part"),
               "other/unplanned.inl": READS.format(name="unplanned")}
    read = {path: sources[path] for path in ("src/built.c", "src/part.inl")}
    items, gaps = collect(sources, builds(read, left_out=("src/old.c",)))
    assert sorted(names(items)) == ["built", "part", "unplanned"]
    [gap] = [gap for gap in gaps if "not in the reviewed builds" in gap]
    assert gap.startswith("api: 2 accepted source files are") and "unassessed" in gap
    assert not any(word in gap for word in ("shipped", "safe", "clean", "not applicable"))


def test_functions_switched_off_everywhere_are_left_out_and_partly_off_ones_are_marked(collect):
    items, gaps = collect({"src/a.c": MIXED}, builds({"src/a.c": MIXED}))
    assert names(items) == ["receive_part"]
    [item] = items
    assert item["switched_off_lines"] == [[4, 5]]
    assert item["excerpt"] == "\n".join(MIXED.split("\n")[:8])  # the source itself is never changed
    assert {line for lines in item["source_subject"]["recognisers"].values() for line in lines} == {2}
    [gap] = [gap for gap in gaps if "not in the reviewed builds" in gap]
    assert gap.startswith("api: 2 recognized functions") and "switched off 1 of them completely" in gap


def test_code_that_one_build_contains_is_sent_unmarked(collect):
    recorded = builds({"src/a.c": MIXED}, {"TRACE_TOOL": "1"})
    items, gaps = collect({"src/a.c": MIXED}, recorded)
    plain, plain_gaps = collect({"src/a.c": MIXED}, BuildFiles({"server": frozenset({"src/a.c"})}))
    assert items == plain and gaps == plain_gaps and len(items) == 3


def test_a_component_without_compiled_code_has_no_question(collect):
    sources = {"src/old.c": READS.format(name="old")}
    items, gaps = collect(sources, builds({"src/built.c": ""}, left_out=("src/old.c",)))
    assert items == [] and any("not in the reviewed builds" in gap for gap in gaps)
    assert _asks(next(rule for rule in PROCEDURES if rule.language == "c-cpp"), items) == set()


def test_what_is_recognised_only_on_switched_off_lines_is_no_question(collect):
    text = ("int part(int s, char *b, char *c) {\n  int n = recv(s, b, 8, 0);\n#ifdef TRACE_TOOL\n"
            "  system(b);\n#endif\n  return n;\n}\n")
    off, _ = collect({"src/a.c": text}, builds({"src/a.c": text}))
    whole, _ = collect({"src/a.c": text}, BuildFiles({"server": frozenset({"src/a.c"})}))
    rules = [rule for rule in PROCEDURES if rule.language == "c-cpp" and rule.evidence_mode == "static_source"]
    lost = [rule for rule in rules if _asks(rule, whole) and not _asks(rule, off)]
    assert lost and any(_asks(rule, off) for rule in rules)
    assert all(_asks(rule, off) <= _asks(rule, whole) for rule in rules)
    assert not any(subjects(rule, off[0]) for rule in lost) and all(subjects(rule, whole[0]) for rule in lost)


HEADER = ("#ifdef QUIET\n#define LOG_EVENT(...) ((void)0)\n#else\n#define LOG_EVENT(...) put_event(__VA_ARGS__)\n"
          "#endif\n")
LOGS = """#include "report.h"
void store(int s, char *b) {
  recv(s, b, 8, 0);
  LOG_EVENT("stored",
            log_value(b));
}
void both(char *b) {
  LOG_EVENT("one");
  write_log(b);
}
#ifdef SERVER
void served(char *b) {
  LOG_EVENT(b);
}
#endif
"""


def test_a_log_line_whose_macro_is_empty_in_every_build_is_still_asked_about(accepted, settings, tmp_path):
    files = {"app/main.cpp": LOGS, "app/report.h": HEADER}
    recorded = {name: build(tmp_path / name, LINUX, files, options=options)
                for name, options in (("server", "-DSERVER -DQUIET"), ("client", "-DQUIET"))}
    boundary = accepted(files, languages=dict.fromkeys(files, "C/C++"))
    made = BuildFiles({name: frozenset(files) for name in recorded}, switched_off=SwitchedOff(list(recorded.values())),
                      recorded=recorded)
    items, gaps = evidence.component_evidence(
        boundary.resolver, "api", boundary.files, replace(settings, max_evidence_per_component=20), builds=made)
    rules = {rule.control: rule for rule in PROCEDURES if rule.language == "c-cpp"}
    for control in ("V16.2.1", "V16.2.5", "V16.4.1"):
        assert _asks(rules[control], items) == {f"log sink in {name}" for name in ("store", "both", "served")}
    assert not [gap for gap in gaps if "log entries" in gap]


def test_the_request_marks_switched_off_lines_and_is_unchanged_without_them(collect):
    def request(items):
        return _encode_owasp_prompt({"task_input": {"evidence": {str(n): item for n, item in enumerate(items)}}},
                                    WireCodec({}))["task_input"]

    items, _ = collect({"src/a.c": MIXED}, builds({"src/a.c": MIXED}))
    sent = request(items)
    shown = sent["evidence"]["E1"]["excerpt"].split("\n")
    assert shown[3] == "  n = recv(s, b, 4096, 0); // [not in the reviewed builds]"
    assert [n for n, line in enumerate(shown, 1) if "reviewed builds" in line] == [4]
    assert "never use them to show that code is safe" in sent["switched_off_note"]
    plain, _ = collect({"src/a.c": MIXED}, BuildFiles({"server": frozenset({"src/a.c"})}))
    assert "reviewed builds" not in str(request(plain)) and "switched_off_note" not in request(plain)


@pytest.mark.parametrize("complete", [True, False])
def test_the_job_leaves_code_out_only_with_complete_compiler_records(tmp_path, monkeypatch, complete):
    from appsec_review.jobs.job_owasp_control_assessment import build_files

    staged = stage_run(tmp_path, extra_sources={"src/old.cpp": READS.format(name="old")},
                       archives={SYNTHETIC: ["scratch/workspace/" + SYNTHETIC_PATH]})

    def recorded(database, *, source_prefix, extraction):
        assert database.is_dir()
        if not complete:
            raise build_files.NotRecorded("its extractor logs are not accepted as complete")
        return Build([Compilation({}, frozenset(), "linux", None, False)], {SYNTHETIC_PATH: [0]},
                     [ReadFile(SYNTHETIC_PATH, pack("")[0])], {}, frozenset(), folds_case=False)

    monkeypatch.setattr(build_files, "recorded_build", recorded)
    found, reasons = accepted_build_files(SimpleNamespace(
        run_root=staged.run_root, inputs=lambda artifact: resolve_artifact_inputs(staged.run_root, artifact)))
    assert found.membership("src/old.cpp") == "not_compiled"
    assert found.leaves_out("src/old.cpp") is complete and not found.leaves_out(SYNTHETIC_PATH)
    assert any("compiler records of a build are unavailable" in reason for reason in reasons) is not complete
