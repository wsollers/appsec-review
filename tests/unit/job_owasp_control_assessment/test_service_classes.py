"""A program that listens through a linked library, or handles network messages, is a network service."""
from __future__ import annotations

import hashlib
from pathlib import Path
import sqlite3
from time import monotonic
from types import SimpleNamespace

import pytest

from appsec_review.owasp_workbench import evidence as evidence_module, linked_classes, service_classes
from appsec_review.owasp_workbench.build_files import BuildFiles
from appsec_review.owasp_workbench.engine import classification_gaps, classify_components
from appsec_review.owasp_workbench.linked_classes import BuildFacts, apply_linked_classes
from tests.unit.job_owasp_control_assessment.support import ScriptedAssessment, accepted_fixture, execute
from tests.unit.job_owasp_control_assessment.test_call_context import MergedGraph
from tests.unit.job_owasp_control_assessment.test_linked_classes import CLI, NETWORK, TEST_ONLY, _component, _requests

LISTENER = ("#include <sys/socket.h>\nint open_port(int s, const struct sockaddr *a) {\n  bind(s, a, 16);\n"
            "  return listen(s, 4);\n}\nint checksum(int v) {\n  return v * 3;\n}\n")
MAIN = "int open_port(int, const void *);\nint run() {\n  return open_port(3, 0);\n}\nint main() {\n  return run();\n}\n"
OUTGOING = ("#include <sys/socket.h>\nint send_report(int s, const struct sockaddr *a) {\n"
            "  if (connect(s, a, 16)) return 1;\n  char b[9];\n  return recv(s, b, 9, 0);\n}\n")
FILES = {"daemon/CMakeLists.txt": "add_executable(daemon main.cpp)\ntarget_link_libraries(daemon PRIVATE net)\n",
         "daemon/main.cpp": MAIN,
         "net/CMakeLists.txt": "add_library(net net.cpp)\n", "net/net.cpp": LISTENER}
CLASSES = {"daemon": (CLI,), "net": (NETWORK,)}


class Calls:
    """A merged graph of ``FILES``: each function with its lines, and the calls between them."""

    def __init__(self, tmp_path, files):
        self.path = tmp_path / "calls.sqlite"
        self.graph = MergedGraph(self.path, {path: hashlib.sha256(text.encode()).hexdigest()
                                             for path, text in files.items()})

    def named(self, *functions, calls=()):
        for function in functions:
            self.graph.symbol(*function)
        for call in calls:
            how = call[4] if len(call) > 4 else "free_function"
            self.graph.call(*call[:4], how=how)
        self.graph.database.commit()
        return self


def _resolver(files, classes, calls, monkeypatch, *, first_party=lambda path: True):
    """The parts of the evidence resolver that the class step reads, over files held in memory."""
    def owners(path):
        return SimpleNamespace(owners=tuple(cid for cid in classes if path.startswith(cid + "/")))

    sources = {path: text for path, text in files.items() if path.endswith((".c", ".cpp", ".cs"))}
    shards = [{"shard_id": "alternate-cpg"}] if calls else []
    monkeypatch.setattr(service_classes, "alternate_cpg_shards", lambda core: shards)
    monkeypatch.setattr(linked_classes, "read_facts", lambda resolver, components: BuildFacts(
        {path: text for path, text in files.items() if path not in sources}, frozenset(sources),
        lambda path: owners(path).owners, {},
        compiled={cid: sum(path.startswith(cid + "/") for path in sources) for cid in classes}))
    core = SimpleNamespace(clock=monotonic, limits=SimpleNamespace(timeout_ms=60_000), target_root=Path("no-such-folder"),
                           _database=lambda shard, deadline: sqlite3.connect(calls.path))
    return SimpleNamespace(
        core=core, scope=SimpleNamespace(source_files=[SimpleNamespace(
            path=path, identity=path, language="C++") for path in sources]),
        _entity=lambda identity: {"path": identity, "location": {
            "file_sha256": hashlib.sha256(files[identity].encode()).hexdigest()}},
        _source=lambda entity: files[entity["path"]].encode(), _is_first_party=first_party, path_owners=owners)


def _apply(files, classes, calls, monkeypatch, handlers=(), builds=None, first_party=lambda path: True, **facts):
    components = [_component(cid, [path for path in files if path.startswith(cid + "/") and not path.endswith(".txt")],
                             *own) for cid, own in classes.items()]
    for cid, extra in facts.items():
        next(item for item in components if item["component_id"] == cid).update(extra)
    limitations = apply_linked_classes(_resolver(files, classes, calls, monkeypatch, first_party=first_party), components, handlers,
                                       builds or BuildFiles())
    found = classify_components(components, assessment_mode="assessment")
    return {item["component_id"]: item for item in found}, limitations, classification_gaps(found)


DAEMON = (("open_port", "net/net.cpp", 2, 5), ("run", "daemon/main.cpp", 2, 4), ("main", "daemon/main.cpp", 5, 7))
REACHED = (("main", "run", "daemon/main.cpp", 6), ("run", "open_port", "daemon/main.cpp", 3))


@pytest.mark.parametrize("own", [(CLI,), ()], ids=["command-line-tool", "no-class"])
def test_a_program_that_reaches_a_listener_in_a_linked_library_is_a_service(tmp_path, monkeypatch, own) -> None:
    calls = Calls(tmp_path, FILES).named(*DAEMON, calls=REACHED)
    found, limitations, _ = _apply(FILES, {**CLASSES, "daemon": own}, calls, monkeypatch)
    assert found["daemon"]["target_classes"] == sorted({*own, NETWORK}) and limitations == []
    [cited] = [item for item in found["daemon"]["tag_citations"] if item["tag"] == NETWORK]
    assert cited["basis"] == "linked-listener" and cited["library"] == "net" and cited["facts"] == [
        "daemon/CMakeLists.txt:2 links net into daemon", "daemon/main.cpp:3 run calls open_port",
        "net/net.cpp:4 open_port opens a listening or bound socket"]
    assert found["net"]["target_classes"] == [NETWORK]  # its questions stay its own, asked once


def test_a_service_hands_its_new_class_down_to_its_other_libraries_and_argument_code(tmp_path, monkeypatch) -> None:
    files = {**FILES, "daemon/CMakeLists.txt": "add_executable(daemon main.cpp)\n"
                                               "target_link_libraries(daemon PRIVATE net args store)\n",
             "args/CMakeLists.txt": "add_library(args args.cpp)\n", "args/args.cpp": "",
             "store/CMakeLists.txt": "add_library(store store.cpp)\n", "store/store.cpp": ""}
    calls = Calls(tmp_path, files).named(*DAEMON, calls=REACHED)
    found, _, _ = _apply(files, {**CLASSES, "args": (CLI,), "store": ()}, calls, monkeypatch)
    assert found["args"]["target_classes"] == found["store"]["target_classes"] == [CLI, NETWORK]


def _unlinked(files):
    return {**files, "daemon/CMakeLists.txt": "add_executable(daemon main.cpp)\n"}


@pytest.mark.parametrize("files, calls, reason", [
    (_unlinked(FILES), REACHED, None),
    (FILES, (("main", "run", "daemon/main.cpp", 6),), "no recorded call leads there"),
    (FILES, (*REACHED[:1], (*REACHED[1], "name_only")), "no recorded call leads there"),
    (FILES, None, "the run has no accepted code graph"),
    ({**FILES, "net/net.cpp": "#include <gtest/gtest.h>\n" + LISTENER}, REACHED, "no line that opens the socket"),
    ({**FILES, "net/net.cpp": LISTENER.replace("sys/socket.h", "sys/un.h").replace(
        "bind(", "struct sockaddr_un u; u.sun_family = AF_UNIX; bind(")}, REACHED, "no line that opens the socket"),
], ids=["not-linked", "never-called", "same-name-only", "no-graph", "test-code", "local-socket"])
def test_a_tool_stays_a_tool_without_a_proven_call(tmp_path, monkeypatch, files, calls, reason) -> None:
    graph = None if calls is None else Calls(tmp_path, files).named(*DAEMON, calls=calls)
    found, limitations, _ = _apply(files, CLASSES, graph, monkeypatch)
    assert found["daemon"]["target_classes"] == [CLI]
    assert [reason in item and "daemon (daemon) links net" in item for item in limitations] == ([True] if reason else [])


def test_a_search_that_stops_at_its_limit_says_so_and_gives_no_class(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(service_classes, "_MAX_STEPS", 1)
    calls = Calls(tmp_path, FILES).named(*DAEMON, ("other", "net/net.cpp", 6, 8), calls=(
        ("other", "open_port", "net/net.cpp", 7), ("main", "other", "daemon/main.cpp", 6)))
    found, [line], _ = _apply(FILES, CLASSES, calls, monkeypatch)
    assert found["daemon"]["target_classes"] == [CLI] and "no recorded call leads there" not in line


def test_a_call_from_test_code_or_from_another_program_proves_nothing(tmp_path, monkeypatch) -> None:
    files = {**FILES, "daemon/port_test.cpp": "#include <gtest/gtest.h>\nvoid listen_test() { open_port(3, 0); }\n",
             "other/CMakeLists.txt": "add_executable(other other.cpp)\ntarget_link_libraries(other net)\n",
             "other/other.cpp": MAIN}
    calls = Calls(tmp_path, files).named(
        DAEMON[0], DAEMON[2], ("listen_test", "daemon/port_test.cpp", 2, 2), ("serve", "other/other.cpp", 2, 4),
        calls=(("listen_test", "open_port", "daemon/port_test.cpp", 2), ("serve", "open_port", "other/other.cpp", 3)))
    test = {"name": "role:test", "basis": "derived", "subject": {"path": "daemon/port_test.cpp"}}
    component = _component("daemon", ["daemon/main.cpp", "daemon/port_test.cpp"], CLI)
    found, _, _ = _apply(files, {**CLASSES, "other": (CLI,)}, calls, monkeypatch,
                         daemon={"routing_context": [*component["routing_context"], test]})
    assert found["daemon"]["target_classes"] == [CLI] and found["other"]["target_classes"] == [CLI, NETWORK]


def _handler(path, **extra):
    return {"path": path, "lines": [7, 20], "function": "on_login", "messages": ["LOGIN"], **extra}


def test_declared_message_handlers_make_a_network_service(tmp_path, monkeypatch) -> None:
    files = {"game/CMakeLists.txt": "add_library(game rules.cpp)\n", "game/rules.cpp": "", "ui/ui.cpp": ""}
    handlers = [_handler("game/rules.cpp"), _handler("ui/ui.cpp", reason="its definition is not known")]
    found, _, gaps = _apply(files, {"game": (), "ui": ()}, None, monkeypatch, handlers)
    assert found["game"]["target_classes"] == [NETWORK] and found["ui"]["target_classes"] == []
    [cited] = found["game"]["tag_citations"]
    assert cited["basis"] == "message-handler" and cited["facts"] == [
        "game/rules.cpp:7 on_login is declared to handle LOGIN"]
    assert any(item.startswith("no target class because") and item.endswith(": ui") for item in gaps)


def test_test_components_never_become_services(tmp_path, monkeypatch) -> None:
    calls = Calls(tmp_path, FILES).named(*DAEMON, calls=REACHED)
    found, _, _ = _apply(FILES, {"daemon": (TEST_ONLY,), "net": (NETWORK,)}, calls, monkeypatch,
                         [_handler("daemon/main.cpp")])
    assert found["daemon"]["target_classes"] == [TEST_ONLY]


def test_every_component_without_a_class_names_its_reason(tmp_path, monkeypatch) -> None:
    files = {"client/report.cpp": OUTGOING, "editor/draw.cpp": "", "rules/build.cs": "", "data/run.cs": "",
             "saves/save.cpp": "", "panel/run.cs": "", "vendored/api.cpp": ""}

    def tags(*names):
        return {"routing_context": [{"name": name, "basis": "declared", "identity": name} for name in names]}

    found, _, gaps = _apply(files, {"client": (), "editor": (), "rules": (), "data": (), "saves": (), "panel": (),
                                   "vendored": (), "empty": ()},
                            None, monkeypatch, first_party=lambda path: not path.startswith("vendored/"),
                            rules=tags("role:build-glue"), saves=tags("mechanism:file"),
                            data={"source_support": {"supported_files": 0}})
    reasons = {cid: item["class_gap"] for cid, item in found.items()}
    assert reasons["empty"]["reason"] == "it is empty: no first-party source file belongs to it, which is no fault"
    assert reasons["client"] == {"reason": "its network code only opens connections to others, so it is a network client",
                                 "detail": "client/report.cpp:3"}
    assert reasons["rules"] == {"reason": "only build code was recognised in it", "detail": "its files are .cs"}
    assert "language" in reasons["data"]["reason"] and reasons["saves"]["detail"] == "mechanism:file"
    assert "only in C and C++" in reasons["panel"]["reason"] and reasons["panel"]["detail"] == "its files are .cs"
    assert reasons["vendored"]["reason"] == "it has only code of other origin"
    assert reasons["editor"]["reason"] == "no evidence shows how it is started or what it receives"
    assert sum(item.startswith("no target class because") for item in gaps) == 8


def test_requests_of_a_run_with_right_classes_do_not_change(tmp_path) -> None:
    """The command-line component stays as it is, so the whole job asks exactly the same as without this step."""
    fixture = accepted_fixture(tmp_path, facets=True)
    with_step, without = ScriptedAssessment(), ScriptedAssessment()
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(evidence_module, "apply_linked_classes", lambda *_: [])
        execute(fixture, without)
    (fixture.run_root / "data/indexes/owasp").rename(tmp_path / "first-receipts")
    (fixture.run_root / "jobs/job_owasp_control_assessment").rename(tmp_path / "first-attempt")
    execute(fixture, with_step)
    assert _requests(without) and _requests(with_step) == _requests(without)
