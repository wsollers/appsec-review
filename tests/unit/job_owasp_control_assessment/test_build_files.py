"""Evidence comes from files a recorded build compiled before files that no build compiled."""
from __future__ import annotations

from dataclasses import replace
from types import SimpleNamespace

import pytest

from appsec_review.inference.wire_codec import WireCodec, _encode_owasp_prompt
from appsec_review.jobs.job_owasp_control_assessment.build_files import BuildTexts, accepted_build_files
from appsec_review.owasp_workbench import evidence
from appsec_review.owasp_workbench.build_files import BuildFiles, name_uncompiled_citations
from appsec_review.runtime.artifacts import resolve_artifact_inputs
from tests.fixtures.graph.job.builder import SYNTHETIC, SYNTHETIC_PATH, TWIN, stage_run

SOURCES = ("a_old.c", "b_old.c", "m.h", "x_other.c", "z.c")
BUILDS = BuildFiles({"server": frozenset({"z.c", "m.h"})}, frozenset({"a_old.c", "b_old.c"}))


def functions(count):
    return "".join(f"int f{n}(int s, char *b) {{\n  return recv(s, b, 8, 0);\n}}\n" for n in range(count))


def collect(accepted, settings, cap, **options):
    boundary = accepted({path: functions(3) for path in SOURCES}, hints=(("a_old.c", 1, 3),),
                        languages=dict.fromkeys(SOURCES, "C/C++"))
    return evidence.component_evidence(boundary.resolver, "api", boundary.files,
                                       replace(settings, max_evidence_per_component=cap), **options)


def paths(items):
    return [item["reference"]["locator"]["path"] for item in items]


def test_compiled_files_and_their_headers_use_the_cap_before_files_no_build_compiled(accepted, settings):
    items, gaps = collect(accepted, settings, 9, builds=BUILDS)
    assert paths(items) == ["z.c"] * 3 + ["m.h"] * 3 + ["x_other.c"] * 3
    assert [item["build_membership"] for item in items] == ["compiled"] * 6 + ["unknown"] * 3
    assert any("6 of the omitted functions are in files that no recorded build compiled" in gap for gap in gaps)
    assert any("6 from files a recorded build compiled or included, 0 from files no recorded build compiled, 3 from "
               "files whose build membership is unknown" in gap for gap in gaps)


def test_files_no_build_compiled_only_share_what_the_other_files_leave(accepted, settings):
    items, gaps = collect(accepted, settings, 11, builds=BUILDS)
    assert paths(items)[9:] == ["a_old.c", "b_old.c"]
    assert {item["build_membership"] for item in items[9:]} == {"not_compiled"}
    assert not any("not applicable" in gap or "safe" in gap for gap in gaps)


def test_the_byte_bound_leaves_out_no_compiled_file(accepted, settings):
    items, gaps = collect(accepted, replace(settings, max_discovery_bytes=1), 60, builds=BUILDS)
    assert {item["build_membership"] for item in items} == {"compiled"}
    assert {item["reference"]["locator"]["path"] for item in items} == {"z.c", "m.h"}
    assert any("discovery byte budget of 1 exhausted" in gap for gap in gaps)


def test_without_a_list_of_compiled_files_the_order_stays_and_the_membership_is_unknown(accepted, settings):
    plain, plain_gaps = collect(accepted, settings, 7)
    labelled, gaps = collect(accepted, settings, 7, builds=BuildFiles())
    assert paths(labelled) == paths(plain) and paths(plain)[0] == "a_old.c" and gaps == plain_gaps
    assert {item["build_membership"] for item in labelled} == {"unknown"}


def _job(staged):
    return SimpleNamespace(run_root=staged.run_root,
                           inputs=lambda artifact: resolve_artifact_inputs(staged.run_root, artifact))


def test_the_accepted_builds_say_which_files_were_compiled(tmp_path):
    extra = {f"src/{name}": functions(1) for name in ("server.cpp", "client.cpp", "shared.h", "old.cpp")}
    prefix = "scratch/workspace/"
    staged = stage_run(tmp_path, twin=True, extra_sources=extra, archives={
        SYNTHETIC: [prefix + path for path in (SYNTHETIC_PATH, "src/server.cpp", "src/shared.h")],
        TWIN: ["C_\\scratch\\workspace\\" + path for path in ("src\\Client.CPP", "src\\shared.h")]})
    builds, reasons = accepted_build_files(_job(staged))
    assert builds.membership("src/old.cpp") == "not_compiled"
    assert {builds.membership(f"src/{name}") for name in ("server.cpp", "client.cpp", "shared.h")} == {"compiled"}
    assert builds.membership("native/main.cpp") == "unknown"
    assert builds.scopes_reading(["src/client.cpp", "src/shared.h"]) == {TWIN}
    assert builds.scopes_reading(["src/shared.h"]) == {SYNTHETIC, TWIN}
    # Without compiler records nothing is left out: the lists only order and label.
    assert not builds.leaves_out("src/old.cpp") and builds.off_lines("src/server.cpp", "#if 0\nint a;\n#endif") == ()
    assert sum("build membership of its files is unknown" in reason for reason in reasons) == len(reasons) - 2
    assert sum("switched off is still assessed" in reason for reason in reasons) == 2


@pytest.mark.parametrize("damage", ["incomplete", "damaged", "missing"])
def test_an_unusable_list_makes_no_file_uncompiled(tmp_path, damage):
    staged = stage_run(tmp_path, extra_sources={"src/old.cpp": functions(1)},
                       archives={SYNTHETIC: ["scratch/workspace/" + SYNTHETIC_PATH]})
    [summary] = staged.run_root.glob("jobs/job_codeql_analysis/**/out/codeql_plan_and_summary/summary.json")
    for path in (summary, summary.parent):
        path.chmod(0o700)
    if damage == "missing":
        summary.unlink()
    else:
        summary.write_text("{" if damage == "damaged" else summary.read_text().replace(
            '"scope_files_in_database": 1', '"scope_files_in_database": 2').replace(
            '"scope_files_in_database":1', '"scope_files_in_database":2'), encoding="utf-8")
    builds, reasons = accepted_build_files(_job(staged))
    assert builds.membership("src/old.cpp") == builds.membership(SYNTHETIC_PATH) == "unknown"
    assert reasons


def test_the_assessor_and_the_reader_see_that_no_build_compiled_a_cited_file(accepted, settings):
    items, _ = collect(accepted, settings, 11, builds=BUILDS)
    encoded = _encode_owasp_prompt({"task_input": {"evidence": {f"id{n}": item for n, item in enumerate(items)}}},
                                   WireCodec({}))
    assert encoded["task_input"]["evidence"]["E1"]["build_membership"] == "compiled"
    assert encoded["task_input"]["evidence"]["E10"]["build_membership"] == "not_compiled"
    assert "never shows that code is safe" in encoded["task_input"]["build_membership_note"]
    old, new = name_uncompiled_citations([{"evidence_used": [items[9]["reference"]], "limitations": ["first"]},
                                          {"evidence_used": [items[0]["reference"]], "limitations": []}], items)
    assert old["limitations"][0] == "first" and "no recorded build compiled: a_old.c" in old["limitations"][1]
    assert new["limitations"] == []


def test_the_text_of_a_build_file_comes_from_the_database_of_that_build(tmp_path, monkeypatch):
    from appsec_review.jobs.job_owasp_control_assessment import build_files

    staged = stage_run(tmp_path, twin=True, archives={SYNTHETIC: ["scratch/workspace/src/a.h"], TWIN: ["other/src/b.h"]})
    monkeypatch.setattr(build_files, "cpp_databases", lambda _: ({"1": SYNTHETIC, "2": TWIN}, ()))
    monkeypatch.setattr(build_files, "command_macros", lambda database, *, source_prefix, extraction: b"#define ON 1\n")
    texts = build_files.BuildTexts(_job(staged))
    assert [len(texts(database, path)) for database in "12" for path in ("src/a.h", "src/b.h")] == [1, 0, 0, 1]
    assert (texts("1", ""), texts("3", "src/a.h"), texts("3", "")) == ([b"#define ON 1\n"], [], [])

    def refused(*_, **__):
        raise build_files.NotRecorded("its extractor logs are not accepted as complete")

    monkeypatch.setattr(build_files, "command_macros", refused)
    assert texts("1", "") == [] and build_files.BuildTexts(SimpleNamespace(run_root=tmp_path / "none"))("1", "src/a.h") == []


def test_the_job_gives_the_stores_the_texts_of_its_builds(monkeypatch):
    from appsec_review.jobs.job_owasp_control_assessment import job as assessment_job

    monkeypatch.setattr(assessment_job, "published_stores", lambda *_: None)
    monkeypatch.setattr(assessment_job, "stores_of_target", lambda *_: SimpleNamespace(paths=(), gaps=()))
    monkeypatch.setattr(assessment_job, "ProgramCallers", lambda *given: given)
    unit = SimpleNamespace(job=SimpleNamespace(run_root=None, metadata_root=None))
    *_, texts = assessment_job._program_callers(unit, [{"reference": {"locator": {"path": "src/a.cpp"}}}])
    assert isinstance(texts, BuildTexts)
