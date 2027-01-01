"""A program that listens through a class of the reviewed code is a network service, without any build record."""
from __future__ import annotations

import pytest

from appsec_review.owasp_workbench import listening_calls
from appsec_review.owasp_workbench.build_files import BuildFiles
from tests.unit.job_owasp_control_assessment.test_linked_classes import CLI, NETWORK
from tests.unit.job_owasp_control_assessment.test_service_classes import Calls, _apply

PORT = """#include <sys/socket.h>
class TcpPort {
public:
  bool Open(int port);
  int Take();
private:
  int fd;
};
bool TcpPort::Open(int port) {
  return listen(fd, 4) == 0;
}
int TcpPort::Take() {
  return accept(fd, 0, 0);
}
"""
DIAL = """#include <sys/socket.h>
#include "port.h"
bool TcpPort::Dial(const char *host) {
  return connect(fd, 0, 16) == 0;
}
"""
TOOL = "int main() {\n  TcpPort port;\n  return port.Open(80);\n}\n"
FILES = {"wrap/port.cpp": PORT, "wrap/dial.cpp": DIAL, "tool/main.cpp": TOOL}
SYMBOLS = (("Open", "wrap/port.cpp", 9, 11), ("Take", "wrap/port.cpp", 12, 14), ("Dial", "wrap/dial.cpp", 3, 5),
           ("main", "tool/main.cpp", 1, 4))
OPENS = ("main", "Open", "tool/main.cpp", 3, "receiver_type")
CLASSES = {"tool": (CLI,), "wrap": (NETWORK,)}


@pytest.fixture
def classed(tmp_path, monkeypatch):
    def run(files, classes, symbols, calls, **more):
        graph = Calls(tmp_path, files).named(*symbols, calls=calls)
        found, limitations, _ = _apply(files, classes, graph, monkeypatch, **more)
        cited = {cid: [fact for tag in item["tag_citations"] if tag["basis"] == "listening-call" for fact in tag["facts"]]
                 for cid, item in found.items()}
        return {cid: item["target_classes"] for cid, item in found.items()}, cited, limitations
    return run


@pytest.mark.parametrize("own", [(CLI,), ()], ids=["command-line-tool", "no-class"])
def test_a_call_of_a_listening_method_makes_a_service_and_cites_both_places(classed, own) -> None:
    classes, cited, limitations = classed(FILES, {**CLASSES, "tool": own}, SYMBOLS, [OPENS])
    assert classes == {"tool": sorted({*own, NETWORK}), "wrap": [NETWORK]} and limitations == []
    assert cited == {"wrap": [], "tool": [
        "tool/main.cpp:3 main calls Open", "wrap/port.cpp:10 Open listens, accepts or receives datagrams"]}


DIALOG = "class Dialog { public: void Open(int page); };\nvoid Dialog::Open(int page) {\n  page = 0;\n}\n"
GTEST = "#include <gtest/gtest.h>\n"


@pytest.mark.parametrize("files, calls", [
    (FILES, [("main", "Dial", "tool/main.cpp", 3, "receiver_type")]),
    (FILES, [(*OPENS[:4], "name_only")]),
    (FILES, [(*OPENS[:4], "free_function")]),
    ({**FILES, "tool/main.cpp": DIALOG + TOOL}, [("show", "DialogOpen", "tool/main.cpp", 3, "receiver_type")]),
    ({**FILES, "tool/main.cpp": TOOL.replace("int main", GTEST + "int main")}, [OPENS]),
    ({**FILES, "wrap/port.cpp": GTEST + PORT}, [OPENS]),
    ({**FILES, "wrap/port.cpp": PORT.replace("  int fd;", "  struct sockaddr_un where;")}, [OPENS]),
], ids=["only-connects", "same-name-only", "free-function-elsewhere", "other-class", "test-caller", "test-wrapper", "local-socket"])
def test_what_does_not_show_that_the_tool_listens(classed, files, calls) -> None:
    symbols = (*SYMBOLS, ("show", "tool/main.cpp", 5, 8), ("DialogOpen", "tool/main.cpp", 2, 4))
    classes, cited, _ = classed(files, CLASSES, symbols, calls)
    assert classes["tool"] == [CLI] and not cited["tool"]


@pytest.mark.parametrize("between, service", [(1, True), (2, False)])
def test_what_starts_an_engine_that_uses_the_network_is_not_a_server(classed, between, service) -> None:
    middle = {f"lib{number}/step.cpp": "int step() {\n  return 0;\n}\n" for number in range(between)}
    names = ["Open", *(f"step{number}" for number in range(between)), "main"]
    calls = [(caller, called, f"lib{number}/step.cpp" if caller != "main" else "tool/main.cpp", 2, "receiver_type")
             for number, (called, caller) in enumerate(zip(names, names[1:], strict=False))]
    symbols = (*SYMBOLS, *((f"step{number}", f"lib{number}/step.cpp", 1, 3) for number in range(between)))
    classes, _, _ = classed({**FILES, **middle}, {**CLASSES, **{f"lib{number}": () for number in range(between)}}, symbols, calls)
    assert (NETWORK in classes["tool"]) is service and classes["lib0"] == [NETWORK]


def test_the_same_function_as_a_compiler_saw_it_is_followed_too(classed) -> None:
    """Calls a compiler recorded lead to an entity of their own, which has one line and the full name."""
    symbols = (*SYMBOLS, ("TcpPort::Open", "wrap/port.cpp", 9, 9))
    classes, cited, _ = classed(FILES, CLASSES, symbols, [("main", "TcpPort::Open", "tool/main.cpp", 3, "receiver_type")])
    assert classes["tool"] == [CLI, NETWORK] and cited["tool"][0] == "tool/main.cpp:3 main calls Open"


class _Off:
    """Builds that read only these files and switched some lines off."""

    def __init__(self, read=(), off=None):
        self.read, self.off = read, off or {}

    def was_read(self, path):
        return path in self.read

    def lines(self, path, text):
        return self.off.get(path, ())


@pytest.mark.parametrize("read, left_out, off, service", [
    ({}, {"tool/main.cpp", "wrap/port.cpp"}, {}, True),                         # no build has any of the tool
    ({"b": frozenset({"tool/other.cpp"})}, {"tool/main.cpp"}, {}, False),       # its builds leave this file out
    ({"b": frozenset({"tool/main.cpp"})}, set(), {"tool/main.cpp": ((3, 3),)}, False),
    ({"b": frozenset({"wrap/port.cpp"})}, set(), {"wrap/port.cpp": ((9, 14),)}, False),
], ids=["tool-in-no-build", "file-left-out", "call-switched-off", "listen-switched-off"])
def test_code_that_the_builds_of_a_component_leave_out_proves_nothing(classed, read, left_out, off, service) -> None:
    files = {**FILES, "tool/other.cpp": "int other() {\n  return 1;\n}\n"}
    builds = BuildFiles(read, frozenset(left_out), frozenset(left_out), frozenset(), _Off(off=off))
    classes, _, _ = classed(files, CLASSES, SYMBOLS, [OPENS], builds=builds)
    assert (NETWORK in classes["tool"]) is service


def test_listening_code_of_no_component_is_named(classed) -> None:
    files = {**FILES, "spare/main.cpp": PORT, "spare/user.cpp": TOOL}
    symbols = (*SYMBOLS, ("use", "spare/user.cpp", 1, 4))
    _, _, limitations = classed(files, CLASSES, symbols, [("use", "Open", "spare/user.cpp", 3, "receiver_type")])
    assert limitations == ["network services: 2 files open a listening socket or call code that does, but belong to no "
                           "component, so nobody is asked about them: spare/main.cpp:10, spare/user.cpp:3"]


def test_a_search_that_stops_at_its_bound_says_so(classed, monkeypatch) -> None:
    monkeypatch.setattr(listening_calls, "_MAX_FUNCTIONS", 0)
    classes, _, [line] = classed(FILES, CLASSES, SYMBOLS, [OPENS])
    assert classes["tool"] == [CLI] and "stopped at its bound" in line


SERVER = """class Worker {
public:
  int Next(char *b) { return recv(fd, b, 9, 0); }
  int fd;
};
class Plain {
public:
  void Start();
};
class JobServer {
public:
  bool Begin() { return port.Open(7); }
  void Handle(const char *name, void (*work)());
  void Count(int number);
private:
  TcpPort port;
  Worker *idle;
  Plain *other;
};
void JobServer::Handle(const char *name, void (*work)()) {
  table[name] = work;
}
void JobServer::Count(int number) {
  limit = number;
}
"""
SERVING = {**FILES, "serve/server.cpp": "#include <sys/socket.h>\n" + SERVER}
SERVER_SYMBOLS = (*SYMBOLS[:3], ("Next", "serve/server.cpp", 4, 4), ("Begin", "serve/server.cpp", 13, 13),
                  ("Handle", "serve/server.cpp", 21, 23), ("Count", "serve/server.cpp", 24, 26))
BEGINS = ("Begin", "Open", "serve/server.cpp", 13, "receiver_type")


@pytest.mark.parametrize("tool, call, service", [
    ("class Mine : public JobServer {\n  int x;\n};\n", None, "tool/main.cpp:1 Mine derives from JobServer"),
    ("class Mid : public Worker {\n  int x;\n};\nclass Mine : public Mid {\n  int y;\n};\n", None,
     "tool/main.cpp:1 Mid derives from Worker"),
    ("class Mine : public Plain {\n  int x;\n};\n", None, None),
    ("class Mine : public TcpPort {\n  int x;\n};\n", None, None),
    ("class Mine {\n  JobServer *seen;\n};\n", None, None),
    ("void work() {\n}\nvoid setup(JobServer &s) {\n  s.Handle(\"a\", work);\n}\n", "Handle",
     "tool/main.cpp:4 setup gives JobServer::Handle a function to call"),
    ("void setup(JobServer &s) {\n\n\n  s.Handle(\"a\", &Mine::Work);\n}\n", "Handle",
     "tool/main.cpp:4 setup gives JobServer::Handle a function to call"),
    ("void setup(JobServer &s) {\n\n\n  s.Count(3);\n}\n", "Count", None),
], ids=["derives-from-server", "derives-from-its-worker", "other-base", "socket-class-that-also-connects", "only-names-it",
        "gives-a-function", "gives-a-method", "gives-a-number"])
def test_deriving_from_a_server_class_or_handing_it_a_function_makes_a_service(classed, tool, call, service) -> None:
    files = {**SERVING, "tool/main.cpp": tool}
    calls = [BEGINS, *([("setup", call, "tool/main.cpp", 4, "receiver_type")] if call else [])]
    symbols = (*SERVER_SYMBOLS, *([("setup", "tool/main.cpp", 1, 5)] if call else []))
    classes, cited, _ = classed(files, {**CLASSES, "serve": ()}, symbols, calls)
    assert classes["serve"] == [NETWORK] and (NETWORK in classes["tool"]) is bool(service)
    if service:
        assert service in cited["tool"][:1] and cited["tool"][-1].startswith("wrap/port.cpp:10 Open listens")
