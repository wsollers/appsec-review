"""Functions that do nothing and bundled libraries are named and set aside; no model is asked and none is clean."""
from __future__ import annotations

from copy import deepcopy
import json
from types import SimpleNamespace

import pytest

from appsec_review.owasp_workbench import evidence
from appsec_review.owasp_workbench.not_asked import does_nothing, library_files, set_aside
from tests.unit.job_owasp_control_assessment.support import ScriptedAssessment, accepted_fixture, execute
from tests.unit.job_owasp_control_assessment.test_linked_classes import SERVER, STORE


def function(text, **changes):
    subject = {"language": "c-cpp", "kind": "function", "complete": True, **changes.pop("subject", {})}
    return {"evidence_id": "ev", "excerpt": text, "source_subject": subject, **changes}


@pytest.mark.parametrize("text", [
    "void Device::Trim() {}",
    "bool Device::Ready() const\n{\n\t// Not on this platform.\n\treturn false;\n}",
    "int Read(void* apBuffer, int aSize) { UNREFERENCED_PARAMETER(apBuffer); (void)aSize; return -1; }",
    "Store* Open(const char* apName) { /* { */ return nullptr; }",
    "std::string Name() { return \"\"; }",
    "Result Empty() { return {}; };",
])
def test_a_function_with_no_effect_does_nothing(text):
    assert does_nothing(function(text))


@pytest.mark.parametrize("record", [
    function("bool Allowed(User* apUser) { return apUser->IsAdmin(); }"),
    function("bool Allowed() { return kAllowEveryone; }"),
    function("const char* Key() { return \"s3cr3t\"; }"),
    function("Store::Store(char* apName) : name(strdup(apName)) {}"),
    function("bool Ready() {\n#if SERVER\n  return true;\n#endif\n}"),
    function("void Stop() { Close(); }"),
    function("bool Ready() { return false; }", subject={"complete": False}),
    function("bool Ready() { return false; }", subject={"language": "python"}),
    function("bool Ready() { return false; }", subject={"kind": "source_region"}),
    function("bool Ready() { return false; }", truncated=True),
    function("bool Ready() { return false; }", redaction={"applied": True}),
], ids=["call", "named-constant", "text", "initialiser", "preprocessor", "effect", "part-of-a-function",
        "other-language", "other-kind", "truncated", "redacted"])
def test_anything_more_is_still_asked(record):
    assert not does_nothing(record)


ROOT = "engine/http/tinyhttp"
FILE = f"{ROOT}/tinyhttp.c"


def library(**changes):
    claims = {"version": {"status": "corroborated", "value": "1.10"}, "license_declared": {"value": "MIT"}}
    return {"gaps": changes.pop("gaps", []), "native_candidate": {
        "root_id": "target", "package_root": ROOT, "identity": {"status": "corroborated", "value": "Tiny-HTTP"},
        "metadata": {"sbom_claims": {**claims, **changes.pop("claims", {})},
                     "curation": {"supporting_paths": [FILE, f"{ROOT}/LICENSE.md"]}}, **changes}}


WRAPPER = {"root": "engine/http", "name": "HttpService", "paths": [FILE, "engine/http/service.cpp"]}


def found(payload, *, owners=("one",), **components):
    return library_files([payload], {FILE: list(owners), "engine/http/service.cpp": ["one"]},
                         {"one": WRAPPER, **components})


def test_only_the_files_of_the_bundled_release_are_library_files():
    assert found(library()) == {FILE: {"name": "Tiny-HTTP", "version": "1.10"}}


@pytest.mark.parametrize("payload", [
    library(identity={"status": "inferred", "value": "Tiny-HTTP"}),
    library(claims={"version": {"status": "inferred", "value": "1.10"}}),
    library(claims={"version": {}}),
    library(claims={"license_declared": {}}),
    library(gaps=[{"kind": "advisory_version_unresolved"}]),
    library(root_id="workspace"),
    library(package_root="."),
    {"name": "tinyhttp", "version": "1.10"},
], ids=["identity", "version", "no-version", "no-license", "not-looked-up", "outside", "whole-target", "manifest"])
def test_a_library_that_is_not_fully_identified_is_still_asked_about(payload):
    assert found(payload) == {}


@pytest.mark.parametrize("owner", [
    {**WRAPPER, "paths": [FILE]},
    {**WRAPPER, "name": "tinyhttp server"},
    {**WRAPPER, "root": "src/tiny_http"},
], ids=["only-library-source", "component-name", "component-folder"])
def test_the_library_itself_as_the_target_is_first_party(owner):
    assert found(library(), owners=("one", "two"), two=owner) == {}


def package(path=FILE, text="void Trim() {}", *, control="V16.5.3"):
    return {"control": {"id": control}, "evidence_references": [function(text)], "proof_obligations": [
        {"supported": True, "evidence_ids": ["ev"], "subject": {"locator": {"path": path}}},
        {"supported": False, "reason": "kept", "evidence_ids": [], "subject": None}]}


def test_a_question_set_aside_says_why_and_is_counted_once():
    packages = [package(), package("engine/http/service.cpp"), package("engine/http/service.cpp", "void Stop() { Close(); }")]
    untouched = deepcopy(packages[2])
    assert set_aside(packages, found(library())) == {"bundled_library": {"V16.5.3": 1}, "does_nothing": {"V16.5.3": 1}}
    of_library, stub = (item["proof_obligations"][0] for item in packages[:2])
    assert not of_library["supported"] and "bundled copy of Tiny-HTTP 1.10" in of_library["reason"]
    assert not stub["supported"] and "the function does nothing" in stub["reason"]
    assert packages[0]["proof_obligations"][1]["reason"] == "kept"
    assert packages[2] == untouched


def test_the_library_facts_come_from_the_dependency_analysis():
    rows = [{"kind": "dependency_package", "payload": library()}]
    asked = []

    def entities(shards, *, kinds, limit):
        asked.append((shards, kinds, limit))
        return rows

    def resolver(job):
        shard = {"producer": {"job": job}}
        return SimpleNamespace(shards={("inventory", "a"): shard}, _original=lambda row: True,
                               scope=SimpleNamespace(store=SimpleNamespace(entities=entities)))

    components = [{"component_id": "one", "root": WRAPPER["root"], "paths": WRAPPER["paths"]}]
    names = {"one": WRAPPER["name"]}
    assert evidence._library_files(resolver("job_target_catalog"), components, names) == {} and not asked
    assert set(evidence._library_files(resolver("job_dependency_intelligence"), components, names)) == {FILE}
    assert asked[0][1:] == (("dependency_package",), None)


@pytest.mark.parametrize(("bundled", "why"), [(False, None), (True, "bundled_library")])
def test_the_job_asks_no_model_about_a_bundled_library(tmp_path, monkeypatch, bundled, why):
    fixture = accepted_fixture(tmp_path, facets="native-network-service", extra_files={
        "native/CMakeLists.txt": ("CMake", "add_executable(server src/main.cpp)\n"
                                           "target_link_libraries(server store)\n"),
        "native/src/main.cpp": ("C++", SERVER), "store/store.cpp": ("C++", STORE),
        "store/CMakeLists.txt": ("CMake", "add_library(store store.cpp)\n")},
        extra_components={"component:0003": ("store", "store/CMakeLists.txt")})
    if bundled:
        monkeypatch.setattr(evidence, "_library_files", lambda *_: {"store/store.cpp": {"name": "Store", "version": "2"}})
    transport = ScriptedAssessment("satisfied")
    outputs = execute(fixture, transport)
    published = json.loads((fixture.run_root / outputs["publication.publish_handoff"]["artifact"]["path"]).read_text(
        encoding="utf-8"))
    asked = {package["component"]["component_id"] for call in transport.calls for package in call.task_input["packages"]}
    counts = published["coverage"]["questions_not_asked_by_reason"]
    [row] = [row for row in outputs["join.deterministic_join"]["joined"]["results"]
             if (row["component_id"], row["control_identity"]) == ("component:0003", "ASVS:5.0.0:V1.2.4")]
    assert asked >= {"component:0001"}
    assert ("component:0003" in asked) is not bundled
    assert set(counts) == ({why} if why else set())
    if bundled:
        assert counts[why]["V1.2.4"] == 1
        assert row["control_status"] != "satisfied"
        assert any("bundled copy of Store 2" in item["reason"] for item in published["non_dispatch_dispositions"])
        assert published["coverage_disposition"] == "partial"
