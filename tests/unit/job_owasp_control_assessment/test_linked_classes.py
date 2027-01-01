"""A first-party library is assessed under the target classes of the programs that contain it."""
from __future__ import annotations

import json
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from appsec_review.owasp_workbench import evidence as evidence_module, linked_classes
from appsec_review.owasp_workbench.engine import classify_components
from appsec_review.owasp_workbench.linked_classes import BuildFacts, Output, build_graph, inherit, own_classes
from tests.unit.job_owasp_control_assessment.support import ScriptedAssessment, accepted_fixture, execute

NETWORK = "target:network-service"
CLI = "target:cli"
TEST_ONLY = "target:test-only"


def _component(cid: str, paths: list[str], *classes: str) -> dict:
    return {"component_id": cid, "project_id": "project", "paths": paths, "evidence": [
        {"schema": "appsec-review/owasp-evidence-reference/1"}], "routing_context": [
        {"name": tag, "basis": "derived", "identity": f"id:{cid}:{tag}", "assignment_id": f"{cid}/{tag}"}
        for tag in classes]}


def _assess(files: dict[str, str], classes: dict[str, tuple[str, ...]], *, vendored: tuple[str, ...] = (),
            manifests: dict[str, str] | None = None, **facts) -> tuple[dict[str, dict], list[str]]:
    """Run the inheritance over ``files``; each component is the folder with its name."""
    def owners(path: str) -> tuple[str, ...]:
        found = [cid for cid in classes if path.startswith(cid + "/")]
        return (max(found, key=len),) if found else ()

    components = [_component(cid, [path for path in files if owners(path) == (cid,)], *own)
                  for cid, own in classes.items()]
    sources = frozenset(path for path in files if path.endswith((".c", ".cpp", ".cs")))
    built = build_graph(BuildFacts(
        {path: text for path, text in files.items() if path not in sources}, sources, owners,
        {manifest: (cid,) for manifest, cid in (manifests or {}).items()},
        compiled={cid: sum(owners(path) == (cid,) for path in sources) for cid in classes}, **facts))
    limitations = inherit(components, built, own_classes(components), lambda path: not path.startswith(vendored)
                          if vendored else True)
    return {item["component_id"]: item for item in components}, limitations


def _classes(component: dict) -> list[str]:
    return classify_components([component], assessment_mode="assessment")[0]["target_classes"]


def _project(kind: str, *references: str, libs: str = "", extra: str = "") -> str:
    items = "".join(f'<ProjectReference Include="{item}" />' for item in references)
    return ('<Project xmlns="http://schemas.microsoft.com/developer/msbuild/2003">'
            f"<PropertyGroup><ConfigurationType>{kind}</ConfigurationType></PropertyGroup>"
            f"<ItemDefinitionGroup><Link><AdditionalDependencies>{libs}%(AdditionalDependencies)"
            f"</AdditionalDependencies></Link></ItemDefinitionGroup><ItemGroup>{items}</ItemGroup>{extra}</Project>")


def test_msbuild_library_takes_the_classes_of_every_program_through_libraries_and_cycles() -> None:
    files = {
        "server/server.vcxproj": _project("Application", r"..\store\store.vcxproj"), "server/main.cpp": "",
        "tool/tool.vcxproj": _project("Application", libs="base.lib;ws2_32.lib;"), "tool/main.cpp": "",
        "store/store.vcxproj": _project("StaticLibrary", r"..\base\base.vcxproj"), "store/store.cpp": "",
        "base/base.vcxproj": _project("StaticLibrary", r"..\store\store.vcxproj"), "base/base.cpp": "",
        "alone/alone.vcxproj": _project("StaticLibrary"), "alone/alone.cpp": ""}
    found, limitations = _assess(files, {"server": (NETWORK,), "tool": (CLI,), "store": (), "base": (), "alone": ()})
    assert _classes(found["base"]) == [CLI, NETWORK]  # the union of both programs
    assert _classes(found["store"]) == [CLI, NETWORK]  # the tool reaches it through base
    by_class = {item["tag"]: item for item in found["base"]["inherited_target_classes"]}
    assert by_class[NETWORK]["program"] == "server" and by_class[NETWORK]["facts"] == [
        "server/server.vcxproj references store/store.vcxproj", "store/store.vcxproj references base/base.vcxproj"]
    assert by_class[NETWORK]["program_class_basis"] == [f"server/{NETWORK}"]
    assert by_class[CLI]["facts"] == ["tool/tool.vcxproj names base.lib as a linker input"]
    citation = classify_components([found["base"]], assessment_mode="assessment")[0]["tag_citations"]
    assert [item["basis"] for item in citation] == ["inherited", "inherited"]
    assert _classes(found["alone"]) == [] and "inherited_target_classes" not in found["alone"]
    assert "inherited_target_classes" not in found["server"] and limitations == []


CMAKE = {
    "server/CMakeLists.txt": "project(server)\nset(PARTS store::store)\nadd_executable(${PROJECT_NAME} main.cpp)\n"
                             "target_link_libraries(${PROJECT_NAME} PRIVATE ${PARTS})\n",
    "server/main.cpp": "",
    "store/CMakeLists.txt": "file(GLOB SRC *.cpp)\nadd_library(store ${SRC})\nadd_library(store::store ALIAS store)\n"
                            "target_link_libraries(store PUBLIC base)\n",
    "store/store.cpp": "",
    "base/CMakeLists.txt": "add_library(base base.cpp)\n", "base/base.cpp": ""}
AUTOMAKE = {
    "server/Makefile.am": "bin_PROGRAMS = server\nserver_SOURCES = main.c\nserver_LDADD = ../store/libstore.la\n",
    "server/main.c": "",
    "store/Makefile.am": "noinst_LTLIBRARIES = libstore.la\nlibstore_la_SOURCES = store.c\n"
                         "libstore_la_LIBADD = $(top_builddir)/base/libbase.la\n",
    "Makefile.am": "SUBDIRS = base store server\n",
    "store/store.c": "",
    "base/Makefile.am": "noinst_LTLIBRARIES = libbase.la\nlibbase_la_SOURCES = base.c\n", "base/base.c": ""}
MAKE = {
    "server/Makefile": "OBJS = $(patsubst %.c,%.o,$(wildcard *.c))\nLIBS = ../store/libstore.a \\\n  -lbase\n"
                       "server: $(OBJS) ../store/libstore.a\n\t$(CC) -o $@ $(OBJS) $(LIBS) -lpthread\n",
    "server/main.c": "",
    "store/Makefile": "libstore.a: store.o\n\t$(AR) rcs $@ $^\n", "store/store.c": "",
    "base/Makefile": "libbase.a: base.o\n\t$(AR) rcs $@ $^\n", "base/base.c": ""}


@pytest.mark.parametrize("files", [CMAKE, AUTOMAKE, MAKE], ids=["cmake", "automake", "make"])
def test_unix_builds_hand_the_class_down_with_the_line_that_links(files) -> None:
    found, limitations = _assess(files, {"server": (NETWORK,), "store": (), "base": ()})
    for library in ("store", "base"):
        assert _classes(found[library]) == [NETWORK]
        assert all(":" in fact for fact in found[library]["inherited_target_classes"][0]["facts"])
    assert limitations == []


def test_recorded_links_need_no_build_file() -> None:
    outputs = (Output("out/server", True, ("server/main.cpp",), ("out/libstore.a",)),
               Output("out/libstore.a", False, ("store/store.cpp",)))
    found, _ = _assess({"server/main.cpp": "", "store/store.cpp": ""}, {"server": (NETWORK,), "store": ()},
                       outputs=outputs)
    assert found["store"]["inherited_target_classes"][0]["facts"] == [
        "the recorded link of out/server reads out/libstore.a"]


def test_recorded_facts_are_read_from_the_accepted_build_and_artifact_indexes() -> None:
    def shard(index: str, job: str) -> dict:
        return {"name": index, "producer": {"job": job}}

    def row(identity: str, kind: str, **payload) -> dict:
        return {"identity": identity, "kind": kind, "name": identity, "payload": payload}

    built, linked = shard("build", "job_cpp_compiled_analysis"), shard("artifacts", "job_artifact_indexing")
    entities = {"build": [row("u1", "compile_unit", target_path="server/main.cpp"), row("o1", "object_file", path="m.o"),
                          row("u2", "compile_unit", target_path="store/store.cpp"), row("o2", "object_file", path="s.o"),
                          row("l", "library", path="libstore.a"), row("e", "executable", path="server")],
                "artifacts": [row("al", "library", workspace_path="lib/libstore.a"),
                              row("ae", "executable", workspace_path="bin/server"),
                              row("ax", "executable", workspace_path="bin/other")]}
    links = {"build": [("u1", "o1", True), ("u2", "o2", True), ("o1", "e", True), ("o2", "l", True), ("l", "e", True)],
             "artifacts": [("al", "ae", True), ("al", "ax", False)]}  # the second is only a guessed mapping
    store = SimpleNamespace(
        entities=lambda shards, *, kinds, limit: [
            item for part in shards for item in entities[part["name"]] if item["kind"] in kinds],
        relations=lambda shards, *, kinds: [
            {"source_id": a, "target_id": b, "exact": exact} for part in shards for a, b, exact in links[part["name"]]])
    resolver = SimpleNamespace(shards={("build", "x"): built, ("artifacts", "x"): linked},
                               scope=SimpleNamespace(store=store))
    assert linked_classes._outputs(resolver) == (
        Output("server", True, ("server/main.cpp",), ("libstore.a",)),
        Output("libstore.a", False, ("store/store.cpp",)))
    assert linked_classes._recorded_links(resolver) == (("bin/server", "lib/libstore.a"),)


def test_an_artifact_link_joins_declared_targets_by_product_name() -> None:
    files = {**CMAKE, "server/CMakeLists.txt": "add_executable(server main.cpp)\n"}
    linked, _ = _assess(files, {"server": (NETWORK,), "store": (), "base": ()},
                        recorded_links=(("bin/server", "lib/libstore.a"),))
    assert _classes(linked["base"]) == [NETWORK]
    assert _classes(_assess(files, {"server": (NETWORK,), "store": (), "base": ()})[0]["base"]) == []


def test_tool_and_test_programs_hand_down_only_their_own_class() -> None:
    files = {"tool/CMakeLists.txt": "add_executable(tool main.cpp)\ntarget_link_libraries(tool codec)\n",
             "tool/main.cpp": "", "codec/CMakeLists.txt": "add_library(codec codec.cpp)\n", "codec/codec.cpp": "",
             "server/CMakeLists.txt": "add_executable(server main.cpp)\nadd_executable(server_checks checks.cpp)\n"
                                      "target_link_libraries(server_checks fakes gtest_main)\n",
             "server/main.cpp": "", "server/checks.cpp": "",
             "fakes/CMakeLists.txt": "add_library(fakes fakes.cpp)\n", "fakes/fakes.cpp": ""}
    found, _ = _assess(files, {"tool": (CLI,), "codec": (), "server": (NETWORK,), "fakes": ()})
    assert _classes(found["codec"]) == [CLI]
    assert _classes(found["fakes"]) == [TEST_ONLY]  # built by the server's own folder, but only into its tests


def test_a_program_built_before_another_is_not_part_of_it() -> None:
    files = {"server/server.vcxproj": _project("Application", r"..\generator\generator.vcxproj"), "server/main.cpp": "",
             "generator/generator.vcxproj": _project("Application", r"..\grammar\grammar.vcxproj"),
             "generator/main.cpp": "",
             "grammar/grammar.vcxproj": _project("StaticLibrary"), "grammar/grammar.cpp": ""}
    found, _ = _assess(files, {"server": (NETWORK,), "generator": (CLI,), "grammar": ()})
    assert _classes(found["grammar"]) == [CLI]


def test_a_program_without_a_class_keeps_the_library_open_and_is_named() -> None:
    files = {"tool/CMakeLists.txt": "add_executable(tool main.cpp)\ntarget_link_libraries(tool store)\n",
             "tool/main.cpp": "", "store/CMakeLists.txt": "add_library(store store.cpp)\n", "store/store.cpp": "",
             "thing/CMakeLists.txt": "add_executable(thing main.cpp)\ntarget_link_libraries(thing store)\n",
             "thing/main.cpp": ""}
    found, limitations = _assess(files, {"tool": (CLI,), "store": (), "thing": ()})
    # Taking the tool's class alone would close the web controls for whatever the other program is.
    assert _classes(found["store"]) == []
    assert found["store"]["target_class_links"]["programs_without_class"] == ["thing (thing)"]
    assert len(limitations) == 1 and "store" in limitations[0] and "thing (thing)" in limitations[0]
    assert _classes(_assess(files, {"tool": (NETWORK,), "store": (), "thing": ()})[0]["store"]) == [NETWORK]


def test_sources_compiled_into_a_program_count_when_they_are_most_of_the_library() -> None:
    def build(*names: str) -> list[str]:
        files = {"server/CMakeLists.txt": f"add_executable(server main.cpp {' '.join('../store/' + x for x in names)})\n",
                 "server/main.cpp": "", **{f"store/{name}.cpp": "" for name in "abcd"}}
        return _classes(_assess(files, {"server": (NETWORK,), "store": ()})[0]["store"])

    assert build("a.cpp", "b.cpp") == [NETWORK]
    assert build("a.cpp") == []  # one shared helper does not put the library into the program


def test_classified_unread_and_vendored_components_stay_byte_identical() -> None:
    files = {**CMAKE, "third/CMakeLists.txt": "add_library(third third.cpp)\n", "third/third.cpp": ""}
    files["server/CMakeLists.txt"] += "target_link_libraries(server PRIVATE third)\n"
    classes = {"server": (NETWORK,), "store": (TEST_ONLY,), "base": (), "third": ()}
    before = {cid: json.dumps(_component(cid, [path for path in files if path.startswith(cid + "/")], *own))
              for cid, own in classes.items()}
    found, _ = _assess(files, classes, vendored=("third/",))
    assert {cid for cid in classes if json.dumps(found[cid]) != before[cid]} == {"base"}
    unread = _component("base", ["base/base.cpp"])
    unread["tag_records_omitted"] = 1
    inherit([unread], build_graph(BuildFacts({}, frozenset(), lambda path: ())), {}, lambda path: True)
    assert "target_class_links" not in unread


SERVER = "int main(int argc, char **argv) {\n  return argc;\n}\n"
STORE = ("#include <sqlite3.h>\n#include <string>\n"
         "int remove_user(sqlite3 *db, const std::string &name) {\n"
         "  std::string sql = \"DELETE FROM users WHERE name = '\" + name + \"'\";\n"
         "  return sqlite3_exec(db, sql.c_str(), nullptr, nullptr, nullptr);\n}\n")
PLAIN = "int add(int a, int b) {\n  return a + b;\n}\n"
STORE_ID, MATH_ID, LOOSE_ID = "component:0003", "component:0004", "component:0005"


def _linked_fixture(tmp_path, *, others: bool = True):
    extra_files, extra_components = {
        "native/CMakeLists.txt": ("CMake", "add_executable(server src/main.cpp)\n"
                                           "target_link_libraries(server store math)\n"),
        "native/src/main.cpp": ("C++", SERVER),
        "store/CMakeLists.txt": ("CMake", "add_library(store store.cpp)\n"), "store/store.cpp": ("C++", STORE),
        "math/CMakeLists.txt": ("CMake", "add_library(math math.cpp)\n"), "math/math.cpp": ("C++", PLAIN),
        "loose/CMakeLists.txt": ("CMake", "add_library(loose loose.cpp)\n"), "loose/loose.cpp": ("C++", STORE),
    }, {STORE_ID: ("store", "store/CMakeLists.txt"), MATH_ID: ("math", "math/CMakeLists.txt"),
        LOOSE_ID: ("loose", "loose/CMakeLists.txt")}
    if not others:
        extra_files = {path: item for path, item in extra_files.items() if not path.startswith(("math/", "loose/"))}
        extra_components = {STORE_ID: extra_components[STORE_ID]}
    return accepted_fixture(tmp_path, facets="native-network-service", extra_files=extra_files,
                            extra_components=extra_components)


def _requests(transport: ScriptedAssessment) -> dict[str, list[str]]:
    found: dict[str, list[str]] = {}
    for call in transport.calls:
        for cid in {package["component"]["component_id"] for package in call.task_input["packages"]}:
            found.setdefault(cid, []).append(json.dumps([call.role, call.task_input], sort_keys=True, default=str))
    return {cid: sorted(items) for cid, items in found.items()}


def test_the_job_assesses_the_sql_library_of_a_network_server(tmp_path) -> None:
    fixture, transport = _linked_fixture(tmp_path), ScriptedAssessment()
    outputs = execute(fixture, transport)
    classes = {item["component_id"]: item["target_classes"]
               for item in outputs["characterization.classify_components"]["classifications"]}
    assert classes[STORE_ID] == classes[MATH_ID] == classes["component:0002"] and NETWORK in classes[STORE_ID]
    assert classes[LOOSE_ID] == []

    rows = {(row["component_id"], row["control_id"]): row for row in outputs["applicability.build_matrix"]["rows"]}
    assert rows[STORE_ID, "V1.2.4"]["outcome"] == "conditional"
    cited = rows[STORE_ID, "V1.2.4"]["target_class_citations"]
    assert {item["basis"] for item in cited} == {"inherited"} and all(
        item["facts"] == ["native/CMakeLists.txt:2 links store into server"] for item in cited)
    assert "no accepted build fact puts it into a program" in rows[LOOSE_ID, "V1.2.4"]["reason"]

    # A class alone asks nothing: the library without a sink or other subject costs no question.
    requests = _requests(transport)
    assert STORE_ID in requests and MATH_ID not in requests and LOOSE_ID not in requests
    unasked = [item for item in outputs["batching.build_packages"]["non_dispatch_dispositions"]
               if item["row_id"] == rows[MATH_ID, "V1.2.4"]["row_id"]]
    assert len(unasked) == 1 and "not assessed: no function to assess" in unasked[0]["reason"]
    joined = {row["row_id"]: row for row in outputs["join.deterministic_join"]["joined"]["results"]}
    result = joined[rows[MATH_ID, "V1.2.4"]["row_id"]]
    assert result["control_status"] not in {"satisfied", "verified", "not_applicable"}
    assert "not assessed: no function to assess" in json.dumps(result)


def test_requests_about_classified_components_do_not_change(tmp_path) -> None:
    fixture = _linked_fixture(tmp_path, others=False)
    with_links, without = ScriptedAssessment(), ScriptedAssessment()
    with patch.object(evidence_module, "apply_linked_classes", lambda *_: []):
        plain = execute(fixture, without)
    # Without its receipts the second run has to send every request again.
    (fixture.run_root / "data/indexes/owasp").rename(tmp_path / "first-receipts")
    (fixture.run_root / "jobs/job_owasp_control_assessment").rename(tmp_path / "first-attempt")
    linked = execute(fixture, with_links)
    before, after = _requests(without), _requests(with_links)
    assert before and set(after) - set(before) == {STORE_ID}
    assert {cid: after[cid] for cid in before} == before
    known = [batch["batch_id"] for batch in plain["batching.partition_work"]["work"]["batches"]]
    assert [batch["batch_id"] for batch in linked["batching.partition_work"]["work"]["batches"]][:len(known)] == known
