"""Functions that do nothing and bundled libraries are named and set aside; no model is asked and none is clean."""
from __future__ import annotations

from copy import deepcopy
import json
from types import SimpleNamespace

import pytest

from appsec_review.jobs.job_dependency_intelligence.native_advisories import observation_records
from appsec_review.owasp_workbench import evidence
from appsec_review.owasp_workbench.not_asked import does_nothing, library_files, set_aside
from tests.unit.job_owasp_control_assessment.support import ScriptedAssessment, accepted_fixture, execute
from tests.unit.job_owasp_control_assessment.test_linked_classes import SERVER, STORE


def function(text, **changes):
    subject = {"language": "c-cpp", "kind": "function", "complete": True,
               "name": text.partition("(")[0].split()[-1].lstrip("*"), **changes.pop("subject", {})}
    return {"evidence_id": "ev", "excerpt": text, "source_subject": subject, **changes}


@pytest.mark.parametrize("text", [
    "void Device::Trim() {}",
    "void Device::Update() const\n{\n\t// Not on this platform.\n\treturn;\n}",
    "void Read(void* apBuffer, int aSize) { UNREFERENCED_PARAMETER(apBuffer); (void)aSize; }",
    "void Open(const char* apName) { /* { */ };",
    "void Validator::Resize() {}",
    "void Dialogue() {}",
])
def test_a_function_with_an_empty_body_does_nothing(text):
    assert does_nothing(function(text))


@pytest.mark.parametrize("text", [
    "bool ValidateToken(const char* apToken) { return true; }",
    "int VerifyCallback(int aOk, void* apStore) { (void)apStore; return 1; }",
    "int KdfIterations() { return 1; }",
    "bool RequiresAuth() { return false; }",
    "Store* Open() { return nullptr; }",
    "int Read() { return -1; }",
    "Result Empty() { return {}; }",
    "std::string Name() { return \"\"; }",
])
def test_a_constant_answer_is_an_answer_and_is_asked_about(text):
    assert not does_nothing(function(text))


@pytest.mark.parametrize("name", [
    "CheckBounds", "Session::ValidateToken", "verify_signature", "AuthorizeRequest", "ClearPassword", "wipe_key",
    "EncryptBlock", "Mutex::Lock", "Unlock", "LogFailure", "AuditEvent", "SanitizeName", "RevokeTokens",
])
def test_an_empty_check_is_asked_about(name):
    assert not does_nothing(function(f"void {name}() {{}}"))


@pytest.mark.parametrize("name", [
    "TerminateSession", "DestroySession", "RegenerateSession", "RotateToken", "ComparePassword", "MatchPassword",
])
def test_an_empty_function_that_handles_a_session_or_a_login_is_asked_about(name):
    assert not does_nothing(function(f"void Manager::{name}() {{}}"))


@pytest.mark.parametrize("statement", [
    "RevokeUnusedTokens(s);", "FreeUnused(s);", "mark_unreferenced(s);", "WIPE(s);", "CLOSE_ALL(s);"])
def test_only_a_macro_that_silences_a_warning_has_no_effect(statement):
    assert not does_nothing(function(f"void Update(Session* s) {{ {statement} }}"))
    assert does_nothing(function("void Update(Session* s) { MY_UNUSED(s); }"))


@pytest.mark.parametrize("record", [
    function("bool Allowed(User* apUser) { return apUser->IsAdmin(); }"),
    function("bool Allowed() { return kAllowEveryone; }"),
    function("const char* Key() { return \"s3cr3t\"; }"),
    function("Store::Store(char* apName) : name(strdup(apName)) {}"),
    function("void Trim() {\n#if SERVER\n  return;\n#endif\n}"),
    function("void Stop() { Close(); }"),
    function("void Trim() {}", subject={"complete": False}),
    function("void Trim() {}", subject={"language": "python"}),
    function("void Trim() {}", subject={"kind": "source_region"}),
    function("void Trim() {}", subject={"name": None}),
    function("void Trim() {}", truncated=True),
    function("void Trim() {}", redaction={"applied": True}),
], ids=["call", "named-constant", "text", "initialiser", "preprocessor", "effect", "part-of-a-function",
        "other-language", "other-kind", "no-name", "truncated", "redacted"])
def test_anything_more_is_still_asked(record):
    assert not does_nothing(record)


ROOT = "engine/http/tinyhttp"
FILE = f"{ROOT}/tinyhttp.c"


def library(**changes):
    claims = {"version": {"status": "corroborated", "value": "1.10"}, "license_declared": {"value": "MIT"}}
    return {"dependency_id": "dependency-1", "name": "tiny-http", "version": "1.10",
            "gaps": changes.pop("gaps", []), "native_candidate": {
        "root_id": "target", "package_root": ROOT, "identity": {"status": "corroborated", "value": "Tiny-HTTP"},
        "metadata": {"sbom_claims": {**claims, **changes.pop("claims", {})},
                     "curation": {"supporting_paths": [FILE, f"{ROOT}/LICENSE.md"]}}, **changes}}


WRAPPER = {"root": "engine/http", "name": "HttpService", "paths": [FILE, "engine/http/service.cpp"]}


def looked_up(**changes):
    """What the dependency analysis records for a library that it looked up by version."""
    summary, = observation_records({"matches": [], "components": [{
        "name": "tiny-http", "version": "1.10", "purl": None, "products_queried": ["tiny_http"], "purl2cpe": [],
        "row_count": 4, "rows_truncated": False, "rows_rejected": 4, "match_count": 0, "unknown_advisories": [],
        "status": "no_match", "dependency_ids": ["dependency-1"], "gaps": [], **changes}]}, {})
    return summary["payload"]


def found(payload, *, owners=("one",), lookups=None, files=(), **components):
    return library_files([payload], [looked_up()] if lookups is None else lookups,
                         {path: list(owners) for path in (FILE, *files)} | {"engine/http/service.cpp": ["one"]},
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


@pytest.mark.parametrize("lookups", [
    [], [looked_up(dependency_ids=["dependency-2"])], [looked_up(version="1.9")], [looked_up(status="undetermined")],
    [looked_up(row_count=0)], [looked_up(rows_truncated=True)], [{**looked_up(), "tool_id": "other"}],
], ids=["never-ran", "other-dependency", "other-version", "undecided", "unknown-product", "cut", "other-tool"])
def test_a_library_that_was_not_looked_up_is_still_asked_about(lookups):
    assert found(library(), lookups=lookups) == {}


def test_only_files_named_after_the_library_are_its_files():
    """The dependency analysis lists every source file in the folder, and a team may keep its own there."""
    own = [f"{ROOT}/{name}" for name in ("glue.cpp", "tinyhttp_glue.cpp", "service.cpp")]
    payload = library()
    payload["native_candidate"]["metadata"]["curation"]["supporting_paths"] += [*own, f"{ROOT}/tinyhttp.h"]
    assert set(found(payload, files=[*own, f"{ROOT}/tinyhttp.h"])) == {FILE, f"{ROOT}/tinyhttp.h"}
    twice = f"{ROOT}/tinyhttp.cpp"
    payload["native_candidate"]["metadata"]["curation"]["supporting_paths"] += [twice]
    assert found(payload, files=[twice]) == {}


def test_a_path_may_use_either_separator():
    payload = library(package_root=ROOT.replace("/", "\\"))
    curation = payload["native_candidate"]["metadata"]["curation"]
    curation["supporting_paths"] = [path.replace("/", "\\") for path in curation["supporting_paths"]]
    assert set(found(payload)) == {FILE}
    first_party = {**WRAPPER, "root": "src\\tiny_http"}
    assert found(library(), owners=("one", "two"), two=first_party) == {}
    questions = [package(FILE.replace("/", "\\"))]
    assert set(set_aside(questions, found(library()))) == {"bundled_library"}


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
    asked = []

    def entities(shards, *, kinds, limit):
        asked.append((kinds, limit))
        payload = library() if kinds == ("dependency_package",) else looked_up()
        return [{"kind": kinds[0], "payload": payload}] if shards else []

    def resolver(job, *indices):
        shard = {"producer": {"job": job}}
        return SimpleNamespace(shards={(index, "a"): shard for index in indices}, _original=lambda row: True,
                               scope=SimpleNamespace(store=SimpleNamespace(entities=entities)))

    components = [{"component_id": "one", "root": WRAPPER["root"], "paths": WRAPPER["paths"]}]
    names = {"one": WRAPPER["name"]}
    assert evidence._library_files(resolver("job_target_catalog", "inventory", "observations"), components, names) == {}
    assert not asked
    of_dependencies = resolver("job_dependency_intelligence", "inventory", "observations")
    assert set(evidence._library_files(of_dependencies, components, names)) == {FILE}
    assert asked == [(("tool_observation",), None), (("dependency_package",), None)]
    without_lookup = resolver("job_dependency_intelligence", "inventory")
    assert evidence._library_files(without_lookup, components, names) == {}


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
