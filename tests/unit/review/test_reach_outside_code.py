"""Issues that aren't in a C++ function: what is decided without a model, what a question shows, and what an answer may do."""
from __future__ import annotations

from dataclasses import replace
import json
from pathlib import Path
import random
from types import SimpleNamespace

import pytest

from appsec_review.config.inference_review import ModelProfileSettings
from appsec_review.inference import ModelResult
from appsec_review.inference.errors import ProviderError
from appsec_review.inference.response_contract import compile_request_response_contract
from appsec_review.interchange import path_gap_records
from appsec_review.jobs.job_inference_security_review.schemas import SchemaSet
from appsec_review.reachability import Builder, Edge, Function, Gap, Root
from appsec_review.review import lead_first_check, reach_judgment_estimate, reach_outside_evidence
from appsec_review.review.issue_stream import Reachability
from appsec_review.review.lead_families import Lead
from appsec_review.review.lead_first_check_sources import SourceBlock
from appsec_review.review.reach_judgment_estimate import FolderSources
from appsec_review.review.reach_judgment_settings import ReachJudgmentSettings
from appsec_review.review.reach_judgment_sources import AcceptedFunctionSources
from appsec_review.review.reach_judgments import UNPROVED, judge_reachability, load_reach_judgment_guidance
from appsec_review.review.reach_outside_code import _OutsideStep, judge_outside_code, load_outside_code_guidance
from appsec_review.review.reach_outside_evidence import declared_names, movable_references
from appsec_review.review.without_input import WRONG_ANYWAY
from appsec_review.storage.shared import SharedArtifacts, publication_scope_for_owner

ROOT = Path(__file__).parents[3]
PROFILE = ModelProfileSettings("copilot-sdk", "claude-haiku-5.5", "low", 64_000, 4_000, 0, 2, 60)
SCHEMAS = SchemaSet(ROOT / "docs/schemas/inference-security-review")
COMMIT = "0123456789abcdef0123456789abcdef01234567"
DIGEST = "sha256:" + "ab" * 32

WORKFLOW = f"""\
on: pull_request_target
jobs:
  build:
    steps:
      - uses: actions/checkout@v5
      - uses: actions/cache@{COMMIT}
      - run: python scripts/units.py
"""
SCRIPT = """\
import csv

def read_units(path):
    with open(path) as table:
        return list(csv.reader(table))

print(read_units("data/units.csv"))
"""
LOCK = """\
version = 3

[[package]]
name = "http"
version = "1.0.0"
source = "registry+https://example.org/index"
dependencies = [
 "url-parts",
]

[[package]]
name = "service"
version = "0.1.0"
dependencies = [
 "http",
]

[[package]]
name = "url-parts"
version = "0.2.0"
source = "registry+https://example.org/index"
"""
FILES = {
    ".github/workflows/build.yml": WORKFLOW,
    "Dockerfile": f"FROM debian@{DIGEST} AS base\nFROM base\nRUN make\n",
    "scripts/units.py": SCRIPT,
    "service/Cargo.lock": LOCK,
    "service/Cargo.toml": '[package]\nname = "service"\n\n[dependencies]\nhttp = "1"\n',
    "service/src/main.rs": "use http::Server;\n\nfn main() {\n    Server::bind(80).run();\n}\n",
    "src/packet.h": "struct CPacket\n{\n\tint m_Size;\n};\n",
    "src/server.cpp": '#include "packet.h"\n\nvoid serve(CPacket *pPacket)\n{\n\tuse(pPacket->m_Size);\n}\n',
    "src/other_os.cpp": "int read_registry()\n{\n\treturn 1;\n}\n",
}

SERVED = {"item": "served", "function": "serve", "statement": "An overflow."}
WORKFLOW_RUN = {"item": "workflow", "path": ".github/workflows/build.yml", "line": 7, "statement": "The job runs code of a stranger."}
TAGGED = {**WORKFLOW_RUN, "item": "tagged", "line": 5, "statement": "An unrelated rule."}
IMAGE = {"item": "image", "path": "Dockerfile", "line": 2, "statement": "The image runs as root."}
SCRIPT_READ = {"item": "script", "path": "scripts/units.py", "line": 4, "statement": "A path is opened."}
PACKAGE = {"item": "package", "path": "service/Cargo.lock", "line": 1, "rule": "CVE-2025-1", "family": "dependency_advisory",
           "statement": "url-parts 0.2.0: overflow", "package": "url-parts",
           "advisory": {"advisories": [{"advisory_id": "GHSA-1", "cve_ids": ["CVE-2025-1"]}], "advisory_text": "parse() overflows."}}
MEMBER = {"item": "member", "path": "src/packet.h", "line": 3, "statement": "The size is not checked."}
NOT_BUILT = {"item": "not_built", "path": "src/other_os.cpp", "line": 3, "statement": "A value is not checked."}
ASKED = (WORKFLOW_RUN, IMAGE, SCRIPT_READ, PACKAGE, MEMBER, NOT_BUILT)

KEPT = ("goes_on", "unknown", None)
JUDGED = ("goes_on", "model_judged", "model_judged")
ASIDE = ("set_aside", "set_aside_by_model", None)


class Model:
    """Answers by rule: ``rule(finding, look)``, and cites the first line of the first source.

    ``ground(look)`` is what a no rests on.
    """

    def __init__(self, rule, line=None, ground=lambda _look: "fixed_values"):
        self.rule, self.line, self.ground = rule, line, ground
        self.asked: list[str] = []
        self.shown: dict[str, dict] = {}            # the finding, and its sources by path and first line
        self.requests = []

    def __call__(self, request, *, timeout_seconds):
        self.requests.append(request)
        given = request.task_input["sources"]
        items = []
        for finding in request.task_input["findings"]:
            subject = finding["issue"]["statement"]
            self.asked.append(subject)
            sources = [given[label] for label in finding["sources"]]
            self.shown[subject] = {**finding, "sources": {(source["path"], source["first_line"]): source["lines"] for source in sources}}
            look = self.asked.count(subject)
            answer = self.rule(finding, look)
            items.append({"lead_id": finding["lead_id"], "answer": answer, "through": self.ground(look) if answer == "no" else None,
                          "reason": "The line shows it.",
                          "evidence": [{"source": finding["sources"][0], "line": self.line or sources[0]["first_line"]}]})
        return ModelResult({"schema": "appsec-review/reach-judgment-result/1", "items": items}, input_tokens=100, output_tokens=10)


def always(answer):
    return Model(lambda *_: answer)


def source_folder(tmp_path, files=FILES):
    for path, text in files.items():
        place = tmp_path / "source" / path
        place.parent.mkdir(parents=True, exist_ok=True)
        place.write_text(text)
    return tmp_path / "source"


def store(tmp_path, files=()):
    """A build with src/server.cpp and src/packet.h, where only ``serve`` is a function. src/other_os.cpp isn't compiled."""
    path = tmp_path / "program.sqlite"
    if not path.exists():
        with Builder(path, build="server", producer="test") as builder:
            builder.add_functions([Function("main", "main", "src/main.cpp", 1, 9), Function("serve", "serve", "src/server.cpp", 3, 6),
                                   Function("size", "CPacket::size", "src/packet.h", 90, 92)])
            builder.add_edges([Edge("main", "serve", "direct_call", path="src/main.cpp", line=5)])
            builder.add_roots([Root("main", "main"), Root("serve", "untrusted_input", source="network", detail="recv")])
            builder.add_gaps([Gap("callers_not_recorded", path=path) for path in ("service/src/main.rs", "src/packet.cpp")])
            builder.add_gaps([Gap("source_file_not_compiled", path="src/other_os.cpp")])
            builder.add_build_files(files)
            builder.finish(complete=True)
    return path


def decide(tmp_path, model, *items, folder=None, sources=None, name="outside", allow_files_not_built=True, **options):
    """The rows and the summary of both steps, over the source in ``folder``. C++ files in no build are asked about, too."""
    folder = folder or source_folder(tmp_path)
    core = tmp_path / f"{name}-core.jsonl"
    given = {"profile": PROFILE, "schemas": SCHEMAS, "sources": sources or FolderSources(folder), "not_reachable_is_proof": True}
    judge_reachability([store(tmp_path)], items, core, infer=None, estimate_only=True, settings=ReachJudgmentSettings(),
                       guidance=load_reach_judgment_guidance(ROOT), allow_files_not_built=allow_files_not_built, **given)
    summary = judge_outside_code(core, items, tmp_path / f"{name}.jsonl", infer=model, guidance=load_outside_code_guidance(ROOT),
                                 **{"settings": ReachJudgmentSettings(enabled=True), "slots": lambda _live, _waiting: 1,
                                    **given, **options})
    return {row["item"]: row for row in rows(tmp_path / f"{name}.jsonl")}, summary


def rows(path):
    return [json.loads(line) for line in path.read_text().splitlines()]


def states(decisions):
    return {item: (row["decision"], row["state"], row["basis"]) for item, row in decisions.items()}


@pytest.mark.parametrize("path, text, moved", [
    (".github/workflows/a.yml", "- uses: actions/checkout@v5", "actions/checkout@v5"),
    (".github/workflows/a.yml", "  uses: 'org/repo/.github/workflows/b.yml@main'  # v1", "org/repo/.github/workflows/b.yml@main"),
    (".github/workflows/a.yml", f"- uses: actions/checkout@{COMMIT} # v5", None),
    (".github/workflows/a.yml", f"- uses: actions/checkout@{COMMIT[:12]}", f"actions/checkout@{COMMIT[:12]}"),
    (".github/workflows/a.yml", "- uses: ./.github/actions/local", None),
    (".github/workflows/a.yml", "- uses: docker://alpine:3", "docker://alpine:3"),
    (".github/workflows/a.yml", f"- uses: docker://alpine@{DIGEST}", None),
    (".github/workflows/a.yml", "  container: debian:12", "debian:12"),
    (".github/workflows/a.yml", "  image: ${{ matrix.image }}", None),
    (".github/workflows/a.yml", "# uses: actions/checkout@v5", None),
    ("docker/Dockerfile.build", "FROM --platform=linux/amd64 debian:12 AS build", "debian:12"),
    ("Dockerfile", "FROM debian", "debian"),
    ("Dockerfile", f"FROM debian:12@{DIGEST}", None),
    ("Dockerfile", "FROM scratch", None),
    ("Dockerfile", "FROM $BASE", None),
    ("docker-compose.yml", "    image: postgres:16", "postgres:16"),
    ("src/uses.yml", "uses: actions/checkout@v5", None),
])
def test_what_its_owner_can_point_at_other_content(path, text, moved):
    assert [found.reference for found in movable_references(path, [text])] == ([moved] if moved else [])


def test_a_stage_or_an_image_that_the_file_builds_has_no_outside_owner():
    assert [found.line for found in movable_references("Dockerfile", ["FROM a:1 AS Build", "FROM build", "FROM b:1"])] == [1, 3]
    assert movable_references("compose.yaml", ["  web:", "    build: .", "    image: web:latest"]) == []


@pytest.mark.parametrize("text, names", [
    ("\tint m_Size = 0; // m_Other", ["m_Size"]),
    ("\tstd::map<int, std::string> m_Names;", ["m_Names"]),
    ("\tchar m_aName[16], m_aClan[12];", ["m_aName", "m_aClan"]),
    ("class CLOCKABLE CLock : public CBase", ["CLock"]),
    ("\tvirtual bool Open(const char *pName) = 0;", ["Open"]),
    ("#define MAX_SIZE 64", ["MAX_SIZE"]),
    ("\treturn Find(Name);", []),
    ("#include <vector>", []),
    ("", []),
])
def test_what_a_line_declares(text, names):
    assert declared_names(text) == names


def test_a_reference_that_can_be_moved_needs_no_question(tmp_path):
    model = always("no")
    decisions, summary = decide(tmp_path, model, TAGGED, {**TAGGED, "item": "pinned", "line": 6, "rule": "unpinned-uses"})
    assert states(decisions) == {"tagged": ("goes_on", "reachable", "movable_reference"), "pinned": ASIDE}
    assert decisions["tagged"]["outside"] == {"kind": "workflow", "reference": {
        "path": ".github/workflows/build.yml", "line": 5, "reference": "actions/checkout@v5"}}
    assert summary["estimate"]["movable_references"] == 1 and len(model.asked) == 2          # both looks at the pinned one
    assert [found["reference"] for found in model.shown["An unrelated rule."]["movable_references"]] == ["actions/checkout@v5"]


def test_each_kind_is_asked_with_its_file_and_every_place_that_names_it(tmp_path):
    model = always("yes")
    decisions, summary = decide(tmp_path, model, *ASKED, SERVED)
    assert states(decisions) == {**{item["item"]: JUDGED for item in ASKED}, "served": ("goes_on", "reachable", "call_path")}
    assert decisions["served"] == rows(tmp_path / "outside-core.jsonl")[-1]                  # not touched
    shown = {item["item"]: model.shown[item["statement"]] for item in ASKED}
    assert {name: finding["question"] for name, finding in shown.items()} == {
        "workflow": "workflow", "image": "container_image", "script": "program", "package": "dependency", "member": "declaration",
        "not_built": "program"}
    places = {name: [path for path, _line in finding["sources"]] for name, finding in shown.items()}
    assert places["workflow"] == [".github/workflows/build.yml"]
    assert places["script"] == ["scripts/units.py", ".github/workflows/build.yml"]
    assert places["member"] == ["src/packet.h", "src/server.cpp"] and places["not_built"] == ["src/other_os.cpp"]
    assert shown["script"]["function"] == "read_units" and shown["not_built"]["function"] == "read_registry"
    assert shown["member"]["all_places_shown_that_name"] == ["m_Size"]

    # the project doesn't name the package but the one that brings it along
    package = shown["package"]
    assert package["needed_by"] == {"http": ["service"], "url-parts": ["http"]} and package["project_packages"] == ["service"]
    assert package["all_places_shown_that_name"] == ["http"] and package["advisory"]["advisory_text"] == "parse() overflows."
    assert places["package"] == ["service/Cargo.lock", "service/Cargo.lock", "service/Cargo.toml", "service/src/main.rs"]
    assert 'name = "url-parts"' in package["sources"]["service/Cargo.lock", 18][1]

    assert summary["calls"] == 1 and summary["kinds"]["program"]["questions"] == 2
    for row in decisions.values():          # the stream reads the rows as they are
        read = Reachability.from_decision(row)
        assert (read.state, read.basis) == (row["state"], row["basis"] or "") and read.program_sha256


@pytest.mark.parametrize("path, kind, function", [
    ("deploy/settings.yml", "config", None), ("service/src/main.rs", "program", "main"), ("deploy/Makefile", "config", None)])
def test_other_files_are_asked_about_by_what_they_are(tmp_path, path, kind, function):
    folder = source_folder(tmp_path, {**FILES, "deploy/settings.yml": "a: 1\n\n\nport: 80\n", "deploy/Makefile": "all:\n\n\n\ttrue\n"})
    model = always("yes")
    decisions, _ = decide(tmp_path, model, {"item": "a", "path": path, "line": 4, "statement": "s"}, folder=folder)
    assert states(decisions) == {"a": JUDGED} and decisions["a"]["outside"]["kind"] == kind
    assert (model.shown["s"]["question"], model.shown["s"].get("function")) == (kind, function)


def test_a_cpp_file_with_an_incomplete_export_is_left_to_the_other_step(tmp_path):
    files = {**FILES, "src/packet.cpp": FILES["src/other_os.cpp"]}
    items = [{"item": path, "path": path, "line": 3, "statement": "s"} for path in ("src/packet.cpp", "service/src/main.rs")]
    decisions, _ = decide(tmp_path, always("yes"), *items, folder=source_folder(tmp_path, files))
    assert ["callers_not_recorded" in row["answer"]["builds"][0]["reasons"] for row in decisions.values()] == [True, True]
    assert states(decisions) == {"src/packet.cpp": KEPT, "service/src/main.rs": JUDGED}
    assert "outside" not in decisions["src/packet.cpp"]


def test_what_waits_for_a_build_is_not_asked_about(tmp_path):
    """The member is in a header that a build has, but in no function. ``header`` is one that the store says nothing about, as of
    any compiled header without a function. The other files are no C++."""
    header = {"item": "header", "path": "src/only_here.h", "line": 2, "statement": "A limit is too high."}
    model = always("yes")
    decisions, summary = decide(tmp_path, model, *ASKED, header, allow_files_not_built=False,
                                folder=source_folder(tmp_path, {**FILES, "src/only_here.h": "#pragma once\n#define LIMIT 9\n"}))
    assert states(decisions) == {**{item["item"]: JUDGED for item in (*ASKED, header)}, "not_built": ("held", "file_not_built", None)}
    assert sorted(model.asked) == sorted(item["statement"] for item in (*ASKED, header) if item is not NOT_BUILT)
    core = {row["item"]: row for row in rows(tmp_path / "outside-core.jsonl")}
    assert decisions["not_built"] == core["not_built"] and summary["items_without_a_function"] == 6
    assert {name: row["place"] for name, row in decisions.items() if "place" in row} == {
        "member": "no_function_at_the_place", "header": "path_without_function_or_gap", "not_built": "file_not_built"}


def test_a_header_that_a_build_lists_is_asked_about(tmp_path):
    """Its build has the file and no function in it, so it waits for no build."""
    header = {"item": "header", "path": "src/only_here.h", "line": 1, "statement": "A limit is too high."}
    store(tmp_path, files=["src/only_here.h"])
    decisions, _ = decide(tmp_path, always("yes"), NOT_BUILT, header, allow_files_not_built=False,
                          folder=source_folder(tmp_path, {**FILES, "src/only_here.h": "#define LIMIT 9\n"}))
    assert states(decisions) == {"not_built": ("held", "file_not_built", None), "header": KEPT}
    assert decisions["header"]["place"] == "no_function_at_the_place"
    assert decisions["header"]["outside"] == {"kind": "declaration"} and decisions["header"]["in_no_build"] is False


def test_a_package_is_looked_for_in_its_own_project_only(tmp_path):
    files = {**FILES, "service/tool/Cargo.lock": LOCK, "service/tool/src/main.rs": "use http::Server;\n",
             "other/main.rs": "use http::Server;\n"}
    model = always("yes")
    decide(tmp_path, model, PACKAGE, folder=source_folder(tmp_path, files))
    assert {path for path, _ in model.shown[PACKAGE["statement"]]["sources"]} == {
        "service/Cargo.lock", "service/Cargo.toml", "service/src/main.rs"}


def test_the_registered_guidance_explains_every_question(tmp_path):
    text = load_outside_code_guidance(ROOT).text
    assert [kind for kind in reach_outside_evidence.KINDS if f"- `{kind}`:" not in text] == ["no_place"]
    model = always("yes")
    decide(tmp_path, model, SCRIPT_READ)
    contract = compile_request_response_contract(model.requests[0])
    assert SCHEMAS.errors("reach-judgment-result", contract["expected_format"]["skeleton"]) == []


def test_only_two_answers_of_no_that_cite_shown_lines_set_an_issue_aside(tmp_path):
    folder = source_folder(tmp_path)
    second = Model(lambda _finding, look: "no" if look == 1 else "yes")
    for name, model, state, asked in [
            ("no", always("no"), ASIDE, 2), ("second", second, KEPT, 2), ("open", always("cannot_tell"), KEPT, 1),
            ("uncited", Model(lambda *_: "no", line=900), KEPT, 1), ("nonsense", always("maybe"), KEPT, None)]:
        decisions, summary = decide(tmp_path, model, SCRIPT_READ, folder=folder, name=name)
        assert states(decisions) == {"script": state}, name
        assert asked is None or len(model.asked) == asked, name
        if name == "no":
            assert decisions["script"]["reasons"] == ["ruled_out_by_model"] and not decisions["script"]["open"]
            record, = rows(tmp_path / "no.judgments.jsonl")
            assert decisions["script"]["judgments"] == [record["id"]] and record["asked_about"] == ["script"]
            assert [look["evidence"] for look in record["looks"]] == [[{"path": "scripts/units.py", "line": 1}]] * 2
            assert decisions["script"]["ruled_out_by"] == [{"question": record["id"], "kind": record["kind"], "answers": [
                {name: look[name] for name in ("answer", "evidence", "model")} for look in record["looks"]]}]
        else:
            assert "file_not_in_program" in decisions["script"]["reasons"] and decisions["script"]["open"], name
            assert summary["states"]["set_aside_by_model"] == 0, name


@pytest.mark.parametrize("ground, asked", [
    (lambda _look: "supplier", 1), (lambda _look: None, 1), (lambda _look: "only the owner starts it", 1),
    (lambda look: "fixed_values" if look == 1 else "supplier", 2)])
def test_a_no_because_of_who_supplies_the_input_sets_no_issue_aside(tmp_path, ground, asked):
    model = Model(lambda *_: "no", ground=ground)
    decisions, summary = decide(tmp_path, model, SCRIPT_READ)
    assert states(decisions) == {"script": KEPT} and len(model.asked) == asked
    record, = rows(tmp_path / "outside.judgments.jsonl")
    look = record["looks"][-1]
    assert (look["answer"], look["given"], look["refused"]) == ("cannot_tell", "no", "not_about_the_path")
    assert (summary["noes_not_about_the_path"], summary["citations_not_found"]) == (1, 0)


COMMENTED = {"scripts/units.py": """\
# helper
\"\"\"Reads units.

Only fixed ones.
\"\"\"
def read(): return input()  # all
\'\'\'x\'\'\'; run()
else:
)

text = \"\"\"
# in a text
\"\"\"
""", "src/run.js": "/* one\n * two */\n#own = 1;\n// three\n/* four */ go();\n<!-- five -->\n});\n", "scripts/run.sql": "-- one\nselect 1;\n"}


@pytest.mark.parametrize(("path", "line", "counts"), [
    *(("scripts/units.py", line, line in (6, 7, 11, 12)) for line in (1, 2, 4, 6, 7, 8, 11, 12)),
    *(("src/run.js", line, line in (3, 5)) for line in (1, 2, 3, 4, 5, 6)), ("scripts/run.sql", 1, False), ("scripts/run.sql", 2, True)])
def test_a_comment_is_no_ground_for_a_no(tmp_path, path, line, counts):
    model = Model(lambda *_: "no", line=line)
    decisions, summary = decide(tmp_path, model, {**SCRIPT_READ, "path": path, "line": 2}, folder=source_folder(tmp_path, {**FILES, **COMMENTED}))
    assert states(decisions) == {"script": ASIDE if counts else KEPT}
    if not counts:
        record, = rows(tmp_path / "outside.judgments.jsonl")
        look = record["looks"][-1]
        assert (look["answer"], look["given"], look["refused"]) == ("cannot_tell", "no", "citation_not_found")


def test_the_request_names_what_a_no_can_rest_on(tmp_path):
    model = always("no")
    decisions, _ = decide(tmp_path, model, SCRIPT_READ)
    assert states(decisions) == {"script": ASIDE}
    grounds = model.requests[0].task_input["answer"]["through_of_a_no"]
    text = load_outside_code_guidance(ROOT).text
    assert "supplier" in grounds and [word for word in grounds if f"`{word}`" not in text] == []


def test_an_issue_goes_on_when_the_two_noes_behind_it_are_missing(tmp_path, monkeypatch):
    monkeypatch.setattr(_OutsideStep, "_proof", lambda *_: {})
    decisions, summary = decide(tmp_path, always("no"), SCRIPT_READ, TAGGED)
    assert states(decisions) == {"script": KEPT, "tagged": ("goes_on", "reachable", "movable_reference")}
    assert decisions["script"]["reasons"] == [UNPROVED] and "ruled_out_by" not in decisions["script"]
    assert summary["kept_in_by_reason"] == {UNPROVED: 1}
    assert (summary["states"]["unknown"], summary["states"]["set_aside_by_model"]) == (1, 0)
    assert summary["kinds"]["program"]["states"] == {"unknown": 1}


def test_nothing_is_asked_when_a_no_could_not_count(tmp_path, monkeypatch):
    monkeypatch.setattr(reach_outside_evidence, "MOST_REQUESTS", 0.02)          # 160 lines
    files = {**FILES, "src/long.sh": "echo\n" * 700, "src/many.h": "int m_Everywhere;\n\n",
             **{f"src/user{number}.cpp": "int a = m_Everywhere;\n" * 60 for number in range(3)}, "yarn.lock": "left-pad@1:\n"}
    named = {
        "nowhere": {"rule": "CHECK_PIE", "statement": "The binary is not relocatable."},
        "secret": {"path": "scripts/units.py", "line": 1, "family": "secret", "statement": "A key."},
        "no_text": {"path": "scripts/units.py", "line": 1},
        "gone": {"path": "scripts/gone.py", "line": 1, "statement": "s"},
        "past_the_end": {"path": "scripts/units.py", "line": 90, "statement": "s"},
        "long": {"path": "src/long.sh", "line": 5, "statement": "s"},
        "everywhere": {"path": "src/many.h", "line": 1, "statement": "`m_Everywhere` is not checked."},
        "declares_nothing": {"path": "src/many.h", "line": 2, "statement": "Something is wrong."},
        "other_lock": {"path": "yarn.lock", "line": 1, "statement": "left-pad", "package": "left-pad"},
    }
    model = always("no")
    decisions, summary = decide(tmp_path, model, *({"item": name, **item} for name, item in named.items()),
                                folder=source_folder(tmp_path, files))
    assert model.asked == [] and set(states(decisions).values()) == {KEPT}
    assert {name: row["open"][0]["status"] for name, row in decisions.items()} == {
        "nowhere": "item_has_no_location", "secret": "not_about_input", "no_text": "issue_text_missing",
        "gone": "source_unavailable", "past_the_end": "source_unavailable", "long": "evidence_shortened",
        "everywhere": "evidence_shortened", "declares_nothing": "uses_not_followed", "other_lock": "uses_not_followed"}
    assert summary["kinds"]["no_place"]["items_not_asked"] == {"item_has_no_location": 1}


def test_a_long_file_is_shown_whole_or_in_parts_that_cover_it(tmp_path):
    for length, in_parts in ((700, False), (9_000, True)):
        folder = tmp_path / str(length)
        script = "".join(f"echo step {number} of the long script\n" for number in range(length))
        files = source_folder(folder, {**FILES, "src/long.sh": script, "Makefile": "all:\n\tsh src/long.sh\n"})
        seen = []

        def rule(finding, _look, seen=seen):
            seen.append(finding)
            return "no"

        model = Model(rule)
        long = {"item": "long", "path": "src/long.sh", "line": 5, "statement": "A step runs."}
        decisions, summary = decide(folder, model, long, folder=files)
        shown = {int(line.partition("|")[0]) for request in model.requests for source in request.task_input["sources"].values()
                 if source["path"] == "src/long.sh" for line in source["lines"]}
        assert states(decisions) == {"long": ASIDE} and shown == set(range(1, length + 1))
        assert summary["questions_in_parts"] == in_parts and any("only_about" in finding for finding in seen) == in_parts
        assert any("Makefile" in {source["path"] for source in request.task_input["sources"].values()} for request in model.requests)


def test_why_an_issue_has_no_place_is_noted_but_not_asked_about(tmp_path):
    why = {"reason": "outside_reviewed_source", "file": "zlib.h", "line": 7}
    kept = {"item": "library", "statement": "An overflow.", "no_place": why}
    decisions, summary = decide(tmp_path, always("no"), kept, {**SCRIPT_READ, "no_place": why})
    assert decisions["library"]["reasons"] == ["item_has_no_location"] and states(decisions)["library"] == KEPT
    assert [one["no_place"] for one in decisions["library"]["open"]] == [why]
    assert "no_place" not in json.dumps(decisions["script"])                     # it has a path
    assert summary["no_place"] == {"outside_reviewed_source": 1}


def test_only_the_use_of_a_dependency_is_asked_about_if_the_weakness_needs_no_input(tmp_path):
    types = {"weaknesses": ["CWE-862", "CWE-295"]}
    model = always("no")
    decisions, summary = decide(tmp_path, model, {**SCRIPT_READ, **types}, {**PACKAGE, **types}, {**TAGGED, **types})
    script = decisions[SCRIPT_READ["item"]]
    assert states(decisions)[SCRIPT_READ["item"]] == KEPT and script["reasons"][0] == WRONG_ANYWAY == script["open"][0]["status"]
    assert summary["kinds"]["program"]["items_not_asked"] == {WRONG_ANYWAY: 1}
    assert decisions[PACKAGE["item"]]["state"] == "set_aside_by_model" and decisions[TAGGED["item"]]["state"] == "reachable"


def test_an_incomplete_search_or_a_shortened_source_is_not_asked_about(tmp_path):
    folder = source_folder(tmp_path)

    class Unsure(FolderSources):
        def naming(self, word):
            return super().naming(word)[0], False

    class Short(FolderSources):
        def block(self, *place, **shown):
            block = super().block(*place, **shown)
            return block and SourceBlock(block.kind, block.path, block.first_line, block.lines[:2], block.name, "shortened")

    for sources, status in ((Unsure(folder), "uses_not_followed"), (Short(folder), "evidence_shortened")):
        model = always("no")
        decisions, _ = decide(tmp_path, model, SCRIPT_READ, folder=folder, sources=sources)
        assert model.asked == [] and states(decisions) == {"script": KEPT}
        assert decisions["script"]["open"][0]["status"] == status


def test_an_issue_is_not_asked_about_if_its_name_is_in_too_many_places(tmp_path, monkeypatch):
    for limit, state in ((6, JUDGED), (5, KEPT)):               # src/server.cpp has 6 lines
        monkeypatch.setattr(reach_outside_evidence, "MOST_REQUESTS", (limit * 8 + 1) / PROFILE.max_input_tokens)
        decisions, _ = decide(tmp_path, always("yes"), MEMBER, name=str(limit))
        assert states(decisions) == {"member": state}


def test_a_macro_and_a_claim_about_a_whole_file_are_followed_by_what_they_declare(tmp_path):
    files = {
        "src/config.h": "// settings\nMACRO_INT(ClRate, cl_rate, 10)\n",
        "src/config.cpp": "#define MACRO_INT(Name, Command, Default) \\\n\tint m_##Name = Default;\n",
        "src/use.cpp": "int rate()\n{\n\treturn config.m_ClRate;\n}\n", "src/server.cpp": FILES["src/server.cpp"],
        "src/packet.h": FILES["src/packet.h"]}
    model = always("yes")
    decide(tmp_path, model, {"item": "a", "path": "src/config.h", "line": 2, "statement": "No upper limit."},
           {"item": "b", "path": "src/packet.h", "line": 1, "statement": "The value of m_Size isn't checked in CPacket."},
           folder=source_folder(tmp_path, files))
    first, second = model.shown["No upper limit."], model.shown["The value of m_Size isn't checked in CPacket."]
    assert first["all_places_shown_that_name"] == ["#define MACRO_INT", "ClRate", "cl_rate", "m_ClRate"]
    assert {path for path, _ in first["sources"]} == {"src/config.h", "src/config.cpp", "src/use.cpp"}
    assert second["all_places_shown_that_name"] == ["CPacket", "m_Size"]


def test_what_a_library_check_says_is_noted_and_decides_nothing(tmp_path):
    folder = source_folder(tmp_path)
    for status in ("not_present", "fixed", "reachable"):
        found = {"id": "1", "cve_id": "cve-2025-1", "library": "url-parts", "version": "0.3", "binary": "service", "status": status,
                 "secret": "x"}
        model = always("cannot_tell")
        decisions, _ = decide(tmp_path, model, PACKAGE, SCRIPT_READ, folder=folder, library=[found, {**found, "cve_id": "CVE-2025-2"}])
        assert states(decisions) == {"package": KEPT, "script": KEPT}
        assert decisions["package"]["outside"]["library_check"] == [{name: found[name] for name in found if name != "secret"}]
        assert "library_check" not in decisions["script"]["outside"] and f'"{status}"' not in json.dumps(
            model.requests[0].task_input)


def test_an_outage_keeps_every_issue_and_a_restart_pays_only_for_what_is_missing(tmp_path, monkeypatch):
    monkeypatch.setattr(lead_first_check._Check, "_wait", lambda *_: None)
    folder = source_folder(tmp_path)
    attempt = tmp_path / "jobs/job_inference_security_review/default/attempt_0001"
    attempt.mkdir(parents=True)
    shared = SharedArtifacts(run_root=tmp_path, attempt_root=attempt, actor={
        "run_id": "2026-12-15-0001", "job_id": "job_inference_security_review", "attempt_id": "attempt_0001"})

    def gone(_request, *, timeout_seconds):
        raise ProviderError("connection failed", retryable=False, code="provider_unavailable")

    with publication_scope_for_owner(shared):
        decisions, summary = decide(tmp_path, gone, *ASKED, folder=folder, shared=shared)
        assert states(decisions) == {item["item"]: KEPT for item in ASKED}
        assert sum(summary["unanswered"].values()) == len(ASKED) and summary["states"]["set_aside_by_model"] == 0

        first = always("no")
        decisions, _ = decide(tmp_path, first, *ASKED, folder=folder, shared=shared)
        assert states(decisions) == {item["item"]: ASIDE for item in ASKED} and len(first.asked) == 2 * len(ASKED)

        again = always("yes")
        extra = {**SCRIPT_READ, "item": "another", "statement": "Another claim."}
        repeated, summary = decide(tmp_path, again, *reversed(ASKED), extra, folder=folder, shared=shared)
        assert again.asked == ["Another claim."] and summary["reused_answers"] == 2 * len(ASKED)
    assert {item: repeated[item]["state"] for item in decisions} == {item: row["state"] for item, row in decisions.items()}


def test_an_outage_that_lasts_is_reported_for_the_job_to_stop_on(tmp_path, monkeypatch):
    monkeypatch.setattr(lead_first_check._Check, "_wait", lambda *_: None)

    def gone(_request, *, timeout_seconds):
        raise ProviderError("connection failed", retryable=True, code="network")

    items = [{**SCRIPT_READ, "item": str(number), "statement": f"Claim {number}."} for number in range(24)]
    decisions, summary = decide(tmp_path, gone, *items)
    assert summary["stopped"] == "provider_unavailable" and sum(summary["unanswered"].values()) == 24
    assert set(states(decisions).values()) == {KEPT}


def test_the_requests_do_not_depend_on_the_order_or_the_ids_of_the_issues(tmp_path):
    folder = source_folder(tmp_path)
    requests = []
    for number in range(2):
        items = [{**item, "item": f"{item['item']}-{number}"} for item in (*ASKED, SERVED, TAGGED)]
        random.Random(number).shuffle(items)
        model = always("no")
        decide(tmp_path, model, *items, folder=folder)
        requests.append([request.task_input for request in model.requests])
    assert requests[0] == requests[1] and len(requests[0]) == 2
    places = [(finding["question"], finding["issue"]["path"], finding["issue"]["line"]) for finding in requests[0][0]["findings"]]
    assert places == sorted(places)                             # so that issues in one file share its source


def test_the_same_question_about_two_issues_is_asked_once(tmp_path):
    model = always("yes")
    decisions, _ = decide(tmp_path, model, SCRIPT_READ, {**SCRIPT_READ, "item": "twin"})
    assert len(model.asked) == 1 and states(decisions) == {"script": JUDGED, "twin": JUDGED}


def test_switched_off_or_as_an_estimate_it_asks_nothing(tmp_path):
    folder = source_folder(tmp_path)
    model = always("no")
    decisions, summary = decide(tmp_path, model, TAGGED, SCRIPT_READ, folder=folder, settings=ReachJudgmentSettings())
    assert states(decisions) == {"tagged": ("goes_on", "reachable", "movable_reference"), "script": KEPT}
    assert model.asked == [] and summary["estimate"] is None and not (tmp_path / "outside.estimate.json").exists()

    decisions, summary = decide(tmp_path, None, TAGGED, SCRIPT_READ, folder=folder, estimate_only=True, name="estimate")
    assert decisions["script"]["open"][0]["status"] == "not_asked" and summary["calls"] == 0
    estimate = json.loads((tmp_path / "estimate.estimate.json").read_text())
    assert summary["estimate"] == estimate and (estimate["questions"], estimate["movable_references"]) == (1, 1)
    assert (estimate["calls"], estimate["calls_with_all_second_looks"]) == (1, 2) and estimate["input_tokens"] > 0
    assert estimate["kinds"]["program"]["questions"] == 1


def test_it_refuses_rows_of_other_issues_and_its_own_input_as_output(tmp_path):
    decide(tmp_path, always("yes"), SCRIPT_READ, MEMBER)
    core = tmp_path / "outside-core.jsonl"
    given = {"settings": ReachJudgmentSettings(enabled=True), "profile": PROFILE, "infer": always("no"), "schemas": SCHEMAS,
             "guidance": load_outside_code_guidance(ROOT), "sources": FolderSources(tmp_path / "source")}
    before = core.read_bytes()
    for items, output, changed in (([MEMBER, SCRIPT_READ], "new.jsonl", {}), ([SCRIPT_READ], "new.jsonl", {}),
                                   ([SCRIPT_READ, MEMBER], core.name, {}), ([SCRIPT_READ, MEMBER], "new.jsonl", {"infer": None})):
        with pytest.raises(ValueError):
            judge_outside_code(core, items, tmp_path / output, **{**given, **changed})
    assert core.read_bytes() == before and not (tmp_path / "new.jsonl").exists()


def test_the_estimate_command_also_covers_the_issues_outside_functions(tmp_path, capsys, monkeypatch):
    monkeypatch.delenv("APPSEC_REVIEW_CONFIG_OVERLAY", raising=False)
    (tmp_path / "items.jsonl").write_text("".join(json.dumps(item) + "\n" for item in (*ASKED, TAGGED, SERVED)))
    arguments = ["--config", str(ROOT / "appsec-review.toml"), "--profile", "dev", "--store", str(store(tmp_path)),
                 "--items", str(tmp_path / "items.jsonl"), "--source-root", str(source_folder(tmp_path)),
                 "--output", str(tmp_path / "core.jsonl"), "--outside", str(tmp_path / "outside.jsonl")]
    assert reach_judgment_estimate.main(arguments) == 0
    lines = capsys.readouterr().out
    estimate = json.loads(lines[lines.index("}\n{") + 2:])
    # All but the one in a function and the one in a C++ file that no build has.
    assert (estimate["items_without_a_function"], estimate["movable_references"], estimate["questions"]) == (6, 1, 5)
    assert len(rows(tmp_path / "outside.jsonl")) == 8


class Core:
    """``search``, ``find`` and ``read_source_lines`` of the retrieval core, over files of which it indexed the beginning."""

    limits = SimpleNamespace(max_results=100)
    indexed = 131_072

    def __init__(self, files, gaps=()):
        self.files, self.gaps = files, gaps

    def _rows(self, paths):
        return {"status": "ok", "pagination": {"next_cursor": None}, "coverage_gaps": list(self.gaps), "results": [
            {"identity": f"file:{path}", "name": path, "payload": {},
             "location": {"path": path, "start_line": 1, "start_byte": 0, "end_byte": len(self.files[path] or "x" * 200_000)}}
            for path in paths]}

    def search(self, *, query, **_):
        return self._rows([path for path, text in self.files.items() if text and query in text[:self.indexed]])

    def find(self, *, kind, path=None, **_):
        return self._rows([at for at in self.files if path in (None, at)] if kind == "source_file" else [])

    def read_source_lines(self, *, identity):
        path = identity.removeprefix("file:")
        if self.files[path] is None:
            raise LookupError(path)
        return {"location": {"path": path, "start_line": 1, "file_sha256": "b" * 64}, "lines": self.files[path].split("\n")}, None


def test_what_an_accepted_lead_says_for_its_question():
    lead = Lead(observation_id="lead", family="dependency_advisory", scanner="osv", rule_id="GHSA-1", native_severity=None,
                reported_severity="unknown", severity_basis="none", message="url-parts 0.2.0: overflow", rule_cwe=(),
                path="service/Cargo.lock", start_line=1, location_exact=True, shard_name="s", shard_id="s", shard_sha256="c" * 64,
                advisory={"advisories": [{"advisory_id": "GHSA-1", "osv": {"summary": "parse() overflows."}}]})

    class Records(Core):
        def find(self, *, identity=None, **_):
            record = {"identity": identity, "payload": {"package": "url-parts", "package_version": "0.2.0"}}
            return {**self._rows([]), "results": [record] if identity == "lead" else []}

    sources = AcceptedFunctionSources(Records({}), job_id="job")
    said = {"statement": "url-parts 0.2.0: overflow", "rule": "GHSA-1", "family": "dependency_advisory"}
    found = sources.facts(lead)
    assert {**said, "package": "url-parts"} == {name: found[name] for name in (*said, "package")}
    assert found["advisory"] == {"advisories": [{"advisory_id": "GHSA-1", "summary": "parse() overflows."}]}
    assert sources.facts(replace(lead, family="code_scanning")) == {**said, "family": "code_scanning"}


@pytest.mark.parametrize(("lead", "location", "why"), [
    ({"unlocated_disposition": "no_source", "unlocated_detail": "a.jar!/A.class"}, None,
     {"reason": "bytecode_without_source", "source": "no_source", "detail": "a.jar!/A.class"}),
    ({"family": "dependency_advisory"}, None, {"reason": "library"}),
    ({"family": "post_build_hardening"}, None, {"reason": "built_file"}),
    ({}, {"producer_location": {"outside_target": True, "outside_target_path": "/usr/include/zlib.h"}, "start_line": 7},
     {"reason": "outside_reviewed_source", "file": "zlib.h", "line": 7}),
    ({}, {"producer_location": {"outside_target": True, "outside_target_path": "C:\\sdk\\include\\zlib.h"}, "start_line": 7},
     {"reason": "outside_reviewed_source", "file": "zlib.h", "line": 7}),
    ({}, {"candidates": ["a/config.h", "b/config.h"], "start_line": 3}, {"reason": "file_not_matched", "file": "config.h", "line": 3}),
    ({}, None, {"reason": "tool_names_no_place"})])
def test_a_lead_without_a_place_says_why(lead, location, why):
    given = Lead(**{**dict(observation_id="lead", family="code_scanning", scanner="codeql", rule_id="r", native_severity=None,
                           reported_severity="unknown", severity_basis="none", message="m", rule_cwe=(), path=None, start_line=None,
                           location_exact=False, shard_name="s", shard_id="s", shard_sha256="c" * 64), **lead})

    class Records(Core):
        def find(self, *, identity=None, **_):
            return {**self._rows([]), "results": [{"identity": identity, "payload": {"locations": [location] if location else []}}]}

    assert AcceptedFunctionSources(Records({}), job_id="job").facts(given)["no_place"] == why


def gap(reason, path):
    record, = path_gap_records("retrieval_indexes.build_path_index", [{"path": path, "reason": reason}])
    return f"source index: {record['gap_id']}"


def test_the_search_says_whether_it_saw_every_file():
    short = {"a.cpp": "use(m_Size);", "b.cpp": "none"}
    long = {**short, "long.cpp": "x\n" * 70_000 + "use(m_Size);"}

    def naming(files, *gaps):
        return AcceptedFunctionSources(Core(files, gaps), job_id="job").naming("m_Size")

    assert naming(short) == (("a.cpp",), True)
    assert naming(short, gap("excluded_directory", ".git")) == (("a.cpp",), True)            # holds no source
    for missing in (gap("excluded_directory", "vendor"), gap("file_too_large", ".git"), "graph index: unknown"):
        assert naming(short, gap("excluded_directory", ".git"), missing) == (("a.cpp",), False)
    assert naming(long) == (("a.cpp", "long.cpp"), True)                                     # past the part in the index
    assert naming({**short, "long.cpp": None}) == (("a.cpp",), False)                        # and it can't be read
