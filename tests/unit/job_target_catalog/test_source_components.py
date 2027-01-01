"""Programs that listen on the network and have no project file get a component from their source."""
from __future__ import annotations

import hashlib

import pytest

from appsec_review.jobs.job_target_catalog import source_components as module
from appsec_review.jobs.job_target_catalog.source_components import source_components

from .support import COMPONENTS, PARTITION, PROJECTS, context, document, handler, partition

MAIN = "int main(int argc, char** argv) { return run(argc); }\n"
IDLE = "int main() { return 0; }\n"
LISTENS = """#include <sys/socket.h>
int run(int port) {
    int s = socket(AF_INET, SOCK_STREAM, 0);
    bind(s, (sockaddr*)&address, sizeof(address));
    listen(s, 5);
    return accept(s, 0, 0);
}
"""
CONNECTS = """#include <sys/socket.h>
int run(int port) {
    int s = socket(AF_INET, SOCK_STREAM, 0);
    return connect(s, (sockaddr*)&address, sizeof(address));
}
"""
LOCAL = """#include <sys/socket.h>
#include <sys/un.h>
int run(int port) {
    sockaddr_un address;
    int s = socket(AF_UNIX, SOCK_STREAM, 0);
    bind(s, (sockaddr*)&address, sizeof(address));
    listen(s, 5);
    return accept(s, 0, 0);
}
"""
WRAPPER_H = "class Stream {\npublic:\n    bool Open(int port);\n    int handle;\n};\n"
WRAPPER = """#include <sys/socket.h>
#include "stream.h"
bool Stream::Open(int port) {
    handle = socket(AF_INET, SOCK_STREAM, 0);
    bind(handle, (sockaddr*)&address, sizeof(address));
    return listen(handle, 5) == 0;
}
"""
WRAPPER_FILES = {"shared/net/stream.h": WRAPPER_H, "shared/net/stream.cpp": WRAPPER}
USES_WRAPPER = '#include "stream.h"\nclass Server {\n    Stream stream;\n    void start() { stream.Open(80); }\n};\n'
GAME = {"component_id": "component:0001", "root": "game", "manifest": "game/game.vcxproj", "manifest_sha256": None}


def _find(files, components=(GAME,), **marks):
    digests, records = {}, []
    for path, text in files.items():
        raw = text.encode()
        digests[path] = raw
        records.append({"path": path, "sha256": hashlib.sha256(raw).hexdigest(), "size_bytes": len(raw),
                        "language": "C++" if path.endswith((".cpp", ".h")) else None, "disposition": "FIRST_PARTY",
                        "generated": False, **marks.get(path.split("/")[0], {})})

    def read(path, sha256):
        assert hashlib.sha256(digests[path]).hexdigest() == sha256
        return digests[path]
    components = [{**item, "manifest_sha256": hashlib.sha256(digests[item["manifest"]]).hexdigest()}
                  if item["manifest"] in digests else item for item in components]
    return source_components(records, components, read=read)


def test_a_program_that_listens_gets_its_folder_as_component():
    found = _find({"tools/relay/main.cpp": MAIN, "tools/relay/net/server.cpp": LISTENS})
    assert found.records(7) == [{
        "component_id": "component:0008", "root": "tools/relay", "manifest": None, "manifest_sha256": None,
        "found_by": "listening-source",
        "found_because": "; ".join(found.roots["tools/relay"])}]
    assert "tools/relay/net/server.cpp:5 listens, accepts or receives datagrams" in found.roots["tools/relay"]
    assert found.gaps == ()


def test_programs_side_by_side_stay_apart():
    found = _find({"tools/a/main.cpp": MAIN, "tools/a/server.cpp": LISTENS,
                   "tools/b/main.cpp": MAIN, "tools/b/server.cpp": LISTENS.replace("run", "serve")})
    assert list(found.roots) == ["tools/a", "tools/b"]


def test_without_a_start_the_folder_of_the_code_is_the_component_and_holds_those_below_it():
    found = _find({"daemon/server.cpp": LISTENS, "daemon/more/second.cpp": LISTENS.replace("run", "serve")})
    assert list(found.roots) == ["daemon"]


@pytest.mark.parametrize("body", [
    "struct S { Stream stream; void go(); };\nvoid S::go() { stream.Open(80); }\n",
    "struct S { std::unique_ptr<Stream> stream; void go() { stream->Open(80); } };\n",
    "void go() { Stream stream; stream.Open(80); }\n",
    "void go() { auto stream = new Stream(); stream->Open(80); }\n",
    "void go(Stream& stream) { stream.Open(80); }\n",
    "struct S : Stream { void go() { Open(80); } };\n",
    "struct S : Stream { };\nvoid go(S* s) { s->Open(80); }\n",
], ids=["member", "pointer", "local", "auto", "parameter", "derived", "object-of-derived"])
def test_a_call_through_a_class_that_listens_counts_by_the_type_of_the_object(body):
    found = _find({**WRAPPER_FILES, "tools/relay/main.cpp": MAIN, "tools/relay/use.cpp": body})
    assert list(found.roots) == ["tools/relay"]
    facts = "; ".join(found.roots["tools/relay"])
    assert "calls Stream::Open" in facts and "shared/net/stream.cpp:6 listens" in facts
    assert found.shared == ("shared/net/stream.cpp",)


@pytest.mark.parametrize("body", [
    "class File { public: bool Open(int mode); };\nvoid go() { File file; file.Open(1); }\n",
    "struct S : Stream { bool Open(int mode) { return mode; } void go() { Open(80); } };\n",
    "void go() { unknown.Open(80); }\n",
    "void go() { ::Open(80); }\n",
    "// stream.Open(80)\nconst char* text = \"Stream stream; stream.Open(80);\";\n",
], ids=["other-class", "own-method", "unknown-object", "system-function", "comment"])
def test_a_method_of_the_same_name_does_not_count(body):
    found = _find({**WRAPPER_FILES, "game/use.cpp": USES_WRAPPER, "tools/edit/main.cpp": MAIN, "tools/edit/use.cpp": body})
    assert found.roots == {}


def test_a_wrapper_that_a_component_uses_is_no_program():
    found = _find({**WRAPPER_FILES, "game/use.cpp": USES_WRAPPER})
    assert (found.roots, found.shared) == ({}, ("shared/net/stream.cpp",))


def test_a_header_that_a_component_includes_makes_the_code_shared():
    included = '#include "../shared/net/stream.h"\nvoid go() { make().Open(80); }\n'
    found = _find({**WRAPPER_FILES, "game/use.cpp": included})
    assert (found.roots, found.shared) == ({}, ("shared/net/stream.cpp",))


@pytest.mark.parametrize("text", [CONNECTS, LOCAL], ids=["outgoing-only", "local-socket"])
def test_code_that_receives_nothing_from_the_network_gets_none(text):
    assert _find({"tools/x/main.cpp": MAIN, "tools/x/net.cpp": text}).roots == {}


@pytest.mark.parametrize("mark", [{"disposition": "THIRD_PARTY"}, {"disposition": "TEST"}, {"disposition": "GENERATED"},
                                  {"generated": True}], ids=["third-party", "test", "generated", "generated-mark"])
def test_code_that_is_not_the_reviewed_program_gets_none(mark):
    assert _find({"lib/main.cpp": MAIN, "lib/server.cpp": LISTENS}, lib=mark).roots == {}


def test_a_file_that_includes_a_test_framework_gets_none():
    assert _find({"check/server.cpp": "#include <gtest/gtest.h>\n" + LISTENS}).roots == {}


def test_a_file_with_an_owner_or_in_a_project_list_is_no_reason():
    project = '<Project><ItemGroup><ClCompile Include="..\\tools\\relay\\server.cpp" /></ItemGroup></Project>'
    files = {"game/game.vcxproj": project, "game/server.cpp": LISTENS, "tools/relay/server.cpp": LISTENS, "tools/relay/main.cpp": MAIN}
    assert _find(files).roots == {}
    assert list(_find({**files, "game/game.vcxproj": "<Project />"}).roots) == ["tools/relay"]


def test_a_component_never_goes_above_another_one():
    below = {**GAME, "root": "tools/game"}
    found = _find({"tools/net/server.cpp": LISTENS, "tools/start/main.cpp": IDLE}, (below,))
    assert list(found.roots) == ["tools/net"]


def test_the_program_that_calls_the_listening_function_is_the_component():
    found = _find({"net/server.cpp": LISTENS, "one/main.cpp": MAIN, "two/main.cpp": IDLE})
    assert (list(found.roots), found.shared) == (["one"], ("net/server.cpp",))


def test_code_in_the_top_folder_stays_named():
    found = _find({"server.cpp": LISTENS, "main.cpp": IDLE})
    assert (found.roots, found.top) == ({}, ("server.cpp",))


def test_programs_beyond_the_bound_are_named(monkeypatch):
    monkeypatch.setattr(module, "MAX_COMPONENTS", 1)
    found = _find({"a/server.cpp": LISTENS, "b/main.cpp": IDLE, "b/server.cpp": LISTENS.replace("run", "serve")})
    assert list(found.roots) == ["b"]
    assert len(found.gaps) == 1 and "a/server.cpp" in found.gaps[0] and "bound of 1" in found.gaps[0]


def _catalog(tmp_path, files):
    records = []
    for path, text in files.items():
        raw = text.encode()
        place = tmp_path / "target" / path
        place.parent.mkdir(parents=True, exist_ok=True)
        place.write_bytes(raw)
        records.append({"path": path, "sha256": hashlib.sha256(raw).hexdigest(), "size_bytes": len(raw), "language": "C++",
                        "disposition": "FIRST_PARTY", "generated": False})
    unit = context(tmp_path, COMPONENTS, {
        PROJECTS: {"projects": [{"root": "game", "manifest": "game/package.json", "sha256": "b" * 64}]},
        PARTITION: partition(records)})
    return unit, handler(COMPONENTS)(unit)


def test_the_catalog_keeps_its_components_and_adds_the_new_one_behind_them(tmp_path, monkeypatch):
    first = {"component_id": "component:0001", "root": "game", "manifest": "game/package.json", "manifest_sha256": "b" * 64}
    unit, result = _catalog(tmp_path / "without", {"game/server.cpp": LISTENS, "tools/x.cpp": CONNECTS})
    assert document(unit, result) == {"schema": "appsec-review/component-catalog/1", "components": [first], "gaps": []}
    unit, result = _catalog(tmp_path / "with", {"game/server.cpp": LISTENS, "tools/x.cpp": LISTENS})
    assert result["components"][0] == first and result["gaps"] == []
    assert [(item["component_id"], item["root"], item["found_by"]) for item in result["components"][1:]] == [
        ("component:0002", "tools", "listening-source")]
    monkeypatch.setattr(module, "MAX_COMPONENTS", 0)
    unit, result = _catalog(tmp_path / "bound", {"tools/x.cpp": LISTENS})
    assert result["components"] == [first] and [gap["code"] for gap in result["gaps"]] == ["truncated"]
    assert "tools/x.cpp" in document(unit, result)["gaps"][0]
