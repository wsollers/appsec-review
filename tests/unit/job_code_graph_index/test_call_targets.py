"""Which function a call leads to: evidence of other tools, class, receiver, qualifier, argument count and build."""
from __future__ import annotations

import hashlib
import re
from typing import Any

import pytest

from appsec_review.jobs.job_code_graph_index import alternate_cpg
from appsec_review.jobs.job_code_graph_index.alternate_cpg import synthesize_alternate_cpg
from appsec_review.jobs.job_code_graph_index.build_membership import builds_of_files
from appsec_review.jobs.job_code_graph_index.call_targets import name_behind_call

_FUNCTION = re.compile(r"^[ \t]*(?:[\w:<>*&]+[ \t]+[*&]*)*((?:\w+::)*~?\w+)\([^;{}]*\)[^;{}()]*\{", re.MULTILINE)
_SCOPE = re.compile(r"\b(?:class|struct|namespace)\s+(\w+)[^;{}()]*\{")
_CALL = re.compile(r"(?<![\w.>])(?:new\s+)?((?:\w+(?:::|->|\.))*(\w+))\(")


def _closing(text: str, opening: int) -> int:
    pairs = {"{": "}", "(": ")"}
    depth = 0
    for at in range(opening, len(text)):
        depth += (text[at] == text[opening]) - (text[at] == pairs[text[opening]])
        if depth == 0:
            return at + 1
    raise AssertionError("unbalanced example")


def _location(path: str, text: str, start: int, end: int) -> dict[str, Any]:
    return {
        "path": path, "file_sha256": hashlib.sha256(text.encode()).hexdigest(), "start_byte": start, "end_byte": end,
            "start_line": text.count("\n", 0, start) + 1, "end_line": text.count("\n", 0, end) + 1,
            "start_column": start - text.rfind("\n", 0, start), "end_column": end - text.rfind("\n", 0, end)}


def _callee_start(text: str, name_at: int) -> int:
    """Where the callee that ends with the name at ``name_at`` starts, brackets included."""
    at = name_at
    while at and (text[at - 1].isalnum() or text[at - 1] in "_:.)]" or text[at - 2:at] == "->"
                  or (text[at - 1].isspace() and re.match(r"\s*(?:->|\.)", text[at - 1:]))):
        if text[at - 1] in ")]":
            depth = 0
            while True:
                at -= 1
                depth += (text[at] in ")]") - (text[at] in "([")
                if not depth:
                    break
            if text[at - 1] == ">":
                at = text.rfind("<", 0, at)
        elif text[at - 2:at] == "->":
            at -= 2
        else:
            at -= 1
    return at


def _parsed(path: str, text: str) -> dict[str, Any]:
    """What the tree-sitter job records for a small C++ file: functions without parameters, and calls."""
    scopes = [(match.start(), _closing(text, match.end() - 1), match.group(1)) for match in _SCOPE.finditer(text)]
    functions, calls = [], []
    for match in _FUNCTION.finditer(text):
        end = _closing(text, match.end() - 1)
        start = match.start() + len(match.group()) - len(match.group().lstrip())
        around = [name for opened, closed, name in scopes if opened < start < closed]
        functions.append({"name": match.group(1).rpartition("::")[2], "qualified_name": "::".join([*around, match.group(1)]),
                          "function_id": f"{path}:{start}", "location": _location(path, text, start, end),
                          "start_line": text.count("\n", 0, start) + 1, "end_line": text.count("\n", 0, end) + 1})
        for call in _CALL.finditer(text, match.end(), end):
            where = _location(path, text, call.start(), _closing(text, call.end() - 1))
            calls.append({"name": call.group(1), "start_line": where["start_line"], "location": where,
                          "identity": f"{path}:{call.start()}"})
        for call in re.finditer(r"[)\]]\s*(?:->|\.)\s*(?:\w+\.)*(\w+)\(", text[:end]):
            if call.start() > match.end():
                first = _callee_start(text, call.start(1))
                where = _location(path, text, first, _closing(text, call.end() - 1))
                calls.append({"name": text[first:call.end(1)], "start_line": where["start_line"], "location": where,
                              "identity": f"{path}:{first}:{call.start(1)}"})
    return {"path": path, "language": "cpp", "functions": functions, "calls": calls}


def _graph(files: dict[str, str], **inputs: Any) -> dict[str, Any]:
    return synthesize_alternate_cpg(
        tree_sitter_files=[_parsed(path, text) for path, text in sorted(files.items())],
        read_declared_source=lambda path: files[path].encode(), source_files=sorted(files), **inputs)


def _how(edge: dict[str, Any]) -> dict[str, Any]:
    return next((item for item in edge["evidence"] if "call_resolution" in item), {})


def _links(graph: dict[str, Any], caller: str = "caller") -> set[tuple[str, str, str]]:
    """Path, qualified name and way of resolution of each function that ``caller`` calls."""
    nodes = {node["node_id"]: node for node in graph["nodes"]}
    return {(nodes[edge["target_id"]]["path"], nodes[edge["target_id"]]["qualified_name"],
             _how(edge).get("call_resolution", "compiler"))
            for edge in graph["edges"] if edge["edge_kind"] == "CALLS" and "tree_sitter" in edge["producers"]
            and nodes[edge["source_id"]]["name"] == caller}


WRONG = {
    "constructor-is-not-a-function-of-another-class": {
        "queue.cpp": "class Queue {\n  struct Event {\n    int kind;\n  };\n  void caller() {\n    Event();\n  }\n};\n",
        "timing.cpp": "class Timing {\n  void Event() {\n  }\n};\n"},
    "too-many-arguments": {
        "actor.cpp": "void caller(Actor* a) {\n  a->Stop(1, 2, 3, 4, 5, 6);\n}\n",
        "motor.cpp": "class Motor {\n  void Stop() {\n  }\n};\n"},
    "object-call-is-not-a-free-function": {
        "actor.cpp": "void caller() {\n  g_found->GetRank();\n}\n",
        "bindings.cpp": "int GetRank() {\n  return 1;\n}\n"},
    "receiver-of-another-class": {
        "actor.cpp": "class Actor {\n  int rank;\n};\nvoid caller(Actor* a) {\n  a->GetRank();\n}\n",
        "motor.cpp": "class Motor {\n  int GetRank() {\n    return 1;\n  }\n};\n"},
    "file-local-function-of-another-file": {
        "list.cpp": "void caller() {\n  GetFile(1);\n}\n",
        "tool.cpp": "static int GetFile(int i) {\n  return i;\n}\n"},
    "std-type-is-not-a-free-function": {
        "names.cpp": "void caller() {\n  std::string(1);\n}\n",
        "vec.cpp": "int string(int v) {\n  return v;\n}\n"},
    "std-type-is-not-a-method": {
        "names.cpp": "void caller() {\n  std::string(1);\n}\n",
        "matrix.cpp": "class Matrix {\n  int string(int v) {\n    return v;\n  }\n};\n"},
    "preprocessor-word-is-not-a-call": {
        "names.cpp": "void caller() {\n#if defined(FAST)\n#endif\n}\n",
        "words.cpp": "int defined(int v) {\n  return v;\n}\n"},
    "std-object": {
        "names.cpp": "void caller() {\n  std::vector<int> held;\n  held.resize(1);\n}\n",
        "matrix.cpp": "class Matrix {\n  int resize(int v) {\n    return v;\n  }\n};\n"},
}


@pytest.mark.parametrize("name", sorted(WRONG))
def test_same_name_alone_does_not_link_what_the_source_rules_out(name: str) -> None:
    assert _links(_graph(WRONG[name])) == set()


RIGHT = {
    "own-class-before-another-class": (
        {"room.cpp": "class Actor {\n  int GetRoom() {\n    return 1;\n  }\n};\n",
         "actor.cpp": "class Motor {\n  int GetRoom();\n  void caller();\n};\nvoid Motor::caller() {\n  GetRoom();\n}\n",
         "motor.cpp": "int Motor::GetRoom() {\n  return 2;\n}\n"},
        {("motor.cpp", "Motor::GetRoom", "own_class")}),
    "base-class": (
        {"base.cpp": "class Base {\n  int Reset() {\n    return 1;\n  }\n};\n",
         "other.cpp": "class Other {\n  int Reset() {\n    return 1;\n  }\n};\n",
         "child.cpp": "class Child : public Base {\n  void caller() {\n    Reset();\n  }\n};\n"},
        {("base.cpp", "Base::Reset", "own_class")}),
    "base-class-before-a-conditional-one": (
        {"base.cpp": "class Base {\n  int Reset() {\n    return 1;\n  }\n};\n",
         "other.cpp": "class Other {\n  int Reset() {\n    return 1;\n  }\n};\n",
         "child.h": "class Child : public Base\n#ifdef TOOLS\n  , public Shown\n#endif\n{\n  int size;\n};\n",
         "main.cpp": "void caller(Child* child) {\n  child->Reset();\n}\n"},
        {("base.cpp", "Base::Reset", "receiver_type")}),
    "smart-pointer-with-a-policy": (
        {"base.cpp": "class Item {\n  int Reset() {\n    return 1;\n  }\n};\n",
         "other.cpp": "class Other {\n  int Reset() {\n    return 1;\n  }\n};\n",
         "ptr.h": "class Counted {\n  int uses;\n};\nusing ItemHeld = Handle<Item>;\n"
                  "using ItemPtr = Pointer<ItemHeld, Counted>;\n",
         "main.cpp": "void caller(ItemPtr item) {\n  item->Reset();\n}\n"},
        {("base.cpp", "Item::Reset", "receiver_type")}),
    "qualified": (
        {"a.cpp": "namespace red {\nint load(int v) {\n  return v;\n}\n}\n",
         "b.cpp": "namespace blue {\nint load(int v) {\n  return v;\n}\n}\n",
         "main.cpp": "void caller() {\n  blue::load(1);\n}\n"},
        {("b.cpp", "blue::load", "qualified")}),
    "overload-by-argument-count": (
        {"a.cpp": "int send(int a) {\n  return a;\n}\nint send(int a, int b, int c) {\n  return a;\n}\n",
         "main.cpp": "void caller() {\n  send(1, 2, 3);\n}\n"},
        {("a.cpp", "send", "free_function")}),
    "default-argument": (
        {"a.h": "class Sender {\n  int send(int a, int b = 2);\n};\n",
         "a.cpp": "int Sender::send(int a, int b) {\n  return a;\n}\n",
         "main.cpp": "void caller(Sender& s) {\n  s.send(1);\n}\n"},
        {("a.cpp", "Sender::send", "receiver_type")}),
    "receiver-type": (
        {"a.cpp": "class Actor {\n  int GetRank() {\n    return 1;\n  }\n};\n",
         "b.cpp": "class Motor {\n  int GetRank() {\n    return 1;\n  }\n};\n",
         "main.cpp": "void caller(Motor* m) {\n  m->GetRank();\n}\n"},
        {("b.cpp", "Motor::GetRank", "receiver_type")}),
    "field-of-own-class": (
        {"a.cpp": "class Actor {\n  int GetRank() {\n    return 1;\n  }\n};\n",
         "b.cpp": "class Motor {\n  int GetRank() {\n    return 1;\n  }\n};\n",
         "main.cpp": "class Car {\n  Motor* motor;\n  void caller() {\n    motor->GetRank();\n  }\n};\n"},
        {("b.cpp", "Motor::GetRank", "receiver_type")}),
    "implementation-of-an-interface": (
        {"a.h": "class Socket {\n  virtual int read(int n) = 0;\n};\n",
         "b.cpp": "class FastSocket : public Socket {\n  int read(int n) {\n    return n;\n  }\n};\n",
         "c.cpp": "class Tape {\n  int read(int n) {\n    return n;\n  }\n};\n",
         "main.cpp": "void caller(Socket* s) {\n  s->read(1);\n}\n"},
        {("b.cpp", "FastSocket::read", "receiver_type")}),
    "constructor": (
        {"a.cpp": "class Event {\n  Event(int kind) {\n  }\n};\n",
         "b.cpp": "class Timing {\n  void Event(int kind) {\n  }\n};\n",
         "main.cpp": "void caller() {\n  new Event(1);\n}\n"},
        {("a.cpp", "Event::Event", "constructor")}),
    "only-free-function-of-that-name": (
        {"a.cpp": "int checksum(int v) {\n  return v;\n}\n", "main.cpp": "void caller() {\n  checksum(1);\n}\n"},
        {("a.cpp", "checksum", "free_function")}),
}


@pytest.mark.parametrize("name", sorted(RIGHT))
def test_the_function_that_the_source_names_is_linked(name: str) -> None:
    files, expected = RIGHT[name]
    graph = _graph(files)
    assert _links(graph) == expected
    assert not any(_how(edge).get("name_only") for edge in graph["edges"])


def test_link_with_only_the_name_behind_it_says_so() -> None:
    graph = _graph({"a.cpp": "class Motor {\n  int GetRank() {\n    return 1;\n  }\n};\n",
                    "main.cpp": "void caller() {\n  g_found->GetRank();\n}\n"})
    assert _links(graph) == {("a.cpp", "Motor::GetRank", "name_only")}
    edge, = (edge for edge in graph["edges"] if edge["edge_kind"] == "CALLS")
    assert (edge["edge_subtype"], _how(edge)["name_only"], edge["resolution_tier"]) == (
        "syntactic_call", True, "syntactic_fallback")


def test_content_of_a_smart_pointer_that_the_source_does_not_name_is_name_only() -> None:
    graph = _graph({"base.cpp": "class Item {\n  int Reset() {\n    return 1;\n  }\n};\n",
                    "ptr.h": "class ItemRef {\n  int uses;\n};\n",
                    "main.cpp": "void caller(ItemRef item) {\n  item->Reset();\n}\n"})
    assert _links(graph) == {("base.cpp", "Item::Reset", "name_only")}


PLATFORMS = ("console_a", "console_b", "console_c", "console_d", "linux", "windows")


def _platform_files() -> dict[str, str]:
    files = {f"net/{name}/socket.cpp": f"class Socket_{name} {{\n  int GetBlocking(int n) {{\n    return n;\n  }}\n}};\n"
             for name in PLATFORMS}
    # The type of the member is chosen by a macro, so the name is all there is.
    files["net/reader.cpp"] = "class Reader {\n  void caller() {\n    m_udp->GetBlocking(1);\n  }\n};\n"
    return files


@pytest.mark.parametrize("built", ["linux", "windows"])
def test_functions_of_other_platforms_do_not_count_against_the_limit(built: str) -> None:
    builds = {f"net/{name}/socket.cpp": 1 << number for number, name in enumerate(PLATFORMS)}
    graph = _graph(_platform_files(), builds_of_file={
        **builds, "net/reader.cpp": builds[f"net/{built}/socket.cpp"]})
    assert _links(graph) == {(f"net/{built}/socket.cpp", f"Socket_{built}::GetBlocking", "name_only")}
    assert not any("omitted" in gap for gap in graph["gaps"])


def test_too_many_candidates_without_build_data_are_one_gap_per_caller() -> None:
    files = _platform_files()
    files["net/reader.cpp"] = files["net/reader.cpp"].replace(
        "GetBlocking(1);\n", "GetBlocking(1);\n    m_tcp->GetBlocking(2);\n")
    graph = _graph(files)
    assert _links(graph) == set()
    assert [gap for gap in graph["gaps"] if gap.startswith("syntactic_call_candidates_omitted")] == [
        "syntactic_call_candidates_omitted: component=net count=1 samples=[net/reader.cpp:3: 2 call(s) to up to 6]"]
    assert any(gap.startswith("alternate_cpg_unlinked_calls: 2 call(s) in 1 function(s)") for gap in graph["gaps"])


def _fact(path: str, line: int, column: int, callee: str, **target: Any) -> dict[str, Any]:
    return {"kind": "call_site", "language": "cpp", "path": path, "start_line": line, "start_column": column,
            "callee": callee, "producer": {"name": "codeql-export"}, **target}


def test_what_a_compiler_based_tool_found_replaces_the_name() -> None:
    files = {"a.cpp": "class Actor {\n  int get() {\n    return 1;\n  }\n};\n",
             "b.cpp": "class Motor {\n  int get() {\n    return 1;\n  }\n};\n",
             "main.cpp": "void caller() {\n  first->get(); second->get();\n}\n"}
    text = files["main.cpp"].splitlines()[1]
    graph = _graph(files, codeql_facts=[
        _fact("main.cpp", 2, text.index("first") + 1, "get", target_path="b.cpp", target_line=2)])
    nodes = {node["node_id"]: node for node in graph["nodes"]}
    by_call: dict[int, set[tuple[str, str]]] = {}
    for edge in graph["edges"]:
        if edge["edge_kind"] == "CALLS" and "tree_sitter" in edge["producers"]:
            by_call.setdefault(edge["location"]["start_column"], set()).add(
                (nodes[edge["target_id"]]["path"], _how(edge).get("call_resolution", "compiler")))
    # The other call with this name on the same line is not settled by it.
    assert by_call == {text.index("first") + 1: {("b.cpp", "compiler")},
                       text.index("second") + 1: {("a.cpp", "name_only"), ("b.cpp", "name_only")}}


def _second_node(path: str, line: int, name: str) -> dict[str, Any]:
    """The function as another tool reports it: only the line of its name."""
    return {"identity": f"{path}#{line}", "name": name.rpartition("::")[2], "language": "cpp",
            "location": {"path": path, "start_line": line, "end_line": line},
            "payload": {"kind": "function", "qualified_name": name, "language": "cpp"}}


def test_two_nodes_of_one_function_are_one_candidate_and_get_one_link() -> None:
    files = {f"{name.lower()}.cpp": f"class {name} {{\n  int GetRank(int n) {{\n    return n;\n  }}\n}};\n"
             for name in ("Actor", "Motor", "Queue")}
    files["main.cpp"] = "void caller() {\n  g_found->GetRank(1);\n}\n"
    graph = _graph(files, symbol_declarations=[
        _second_node(path, 2, f"{path[:-4].title()}::GetRank") for path in sorted(files) if path != "main.cpp"])
    named = [node["node_id"] for node in graph["nodes"] if node["node_kind"] == "function" and node["name"] == "GetRank"]
    assert len(named) == 6   # More than the limit, but only three functions
    calls = [edge for edge in graph["edges"] if edge["edge_kind"] == "CALLS"]
    paths = {node["node_id"]: node["path"] for node in graph["nodes"]}
    assert sorted(paths[edge["target_id"]] for edge in calls) == ["actor.cpp", "motor.cpp", "queue.cpp"]


def test_instances_of_a_template_are_one_candidate() -> None:
    text = "template <class T> struct Holder {\n  static T& Main() {\n  }\n};\n"
    at = text.index("Main")
    instances = []
    for number in range(6):   # More than the limit
        one = _second_node("holder.h", 2, f"Holder<Kind{number}>::Main")
        instances.append({**one, "identity": f"holder.h#{number}", "location": _location("holder.h", text, at, at + 4)})
    files = {"holder.h": text, "main.cpp": "void caller() {\n  Holder::Main();\n}\n"}
    graph = synthesize_alternate_cpg(
        tree_sitter_files=[_parsed("main.cpp", files["main.cpp"])], symbol_declarations=instances,
        read_declared_source=lambda path: files[path].encode(), source_files=sorted(files))
    nodes = {node["node_id"]: node for node in graph["nodes"]}
    calls = [edge for edge in graph["edges"] if edge["edge_kind"] == "CALLS"]
    assert [nodes[edge["target_id"]]["name"] for edge in calls] == ["Main"]


def test_link_to_a_function_with_two_nodes_goes_where_the_compiler_based_tool_leads() -> None:
    files = {"a.cpp": "class Actor {\n  int get() {\n    return 1;\n  }\n};\n",
             "main.cpp": "void caller() {\n  first->get();\n}\n"}
    graph = _graph(files, symbol_declarations=[_second_node("a.cpp", 2, "Actor::get")],
                   codeql_facts=[_fact("main.cpp", 2, 3, "get", target_path="a.cpp", target_line=2)])
    edge, = (edge for edge in graph["edges"] if edge["edge_kind"] == "CALLS")
    assert edge["producers"] == ["codeql", "tree_sitter"]


def test_inherited_constructors_accept_the_arguments_of_the_base_class() -> None:
    files = {"color.h": "class Tint : public Base {\npublic:\n  using Base::Base;\n  Tint() = default;\n};\n",
             "main.cpp": "void caller() {\n  use(Tint(1, 2, 3));\n}\n"}
    graph = _graph(files, symbol_declarations=[
        {"identity": f"color.h#{line}", "name": "Tint", "language": "cpp",
         "location": {"path": "color.h", "start_line": line, "end_line": line},
         "payload": {"kind": "function", "qualified_name": "Tint::Tint", "language": "cpp"}} for line in (3, 4)])
    assert _links(graph) == {("color.h", "Tint::Tint", "constructor")}


def test_target_outside_the_reviewed_code_leaves_no_name_match() -> None:
    files = {"a.cpp": "class Actor {\n  int get() {\n    return 1;\n  }\n};\n",
             "main.cpp": "void caller() {\n  first->get();\n}\n"}
    assert _links(_graph(files)) == {("a.cpp", "Actor::get", "name_only")}
    outside = _fact("main.cpp", 2, 3, "")
    outside["callee"] = {"display": "std::unique_ptr::get", "symbol": None, "dispatch": "external_undefined"}
    assert _links(_graph(files, codeql_facts=[outside])) == set()


def test_builds_of_files_leaves_out_what_a_build_may_have_read() -> None:
    def scope(files: list[str], compiled: list[str] | None, language: str = "cpp") -> dict[str, Any]:
        return {"language": language, "files": [{"path": path} for path in files],
                "build_membership": {} if compiled is None else {"compiled": compiled}}
    assert builds_of_files([scope(["a.cpp", "b.cpp"], ["a.cpp"]), scope(["a.cpp", "c.cpp"], ["a.cpp", "c.cpp"]),
                            scope(["d.cpp"], None), scope(["e.py"], ["e.py"], "python")]) == {
        "a.cpp": 3, "b.cpp": 0, "c.cpp": 2}


@pytest.mark.parametrize(("callee", "name"), [
    ("Desk::Main().Open", "Open"),
    ("a->b(1).c", "c"),
    ("rows[find(x)].load", "load"),
    ("a.b()\n    ->c()\n    .d", "d"),
    ("pick<Desk>(a, \")\").get<int>", "get"),
    ("a(1).b.c", "c"),
    ("(*desk).open", "open"),
    ("((Desk*)raw)->open", "open"),
    ("static_cast<Desk*>(raw)->template open<int>", "open"),
    ("\u00e9(1).open", "open"),
    ("open", None),
    ("a->b.c", None),
    ("make()", None),
    ("a(1).b(", None),
    ("a)(.b().c", None),
    ("a().operator()", None),
])
def test_name_behind_a_call_is_found_or_left_alone(callee: str, name: str | None) -> None:
    found = name_behind_call(callee)
    assert (found and found[0]) == name
    if found:
        assert callee.encode()[found[1]:].startswith(found[0].encode())


DESK = "struct Lamp {\n  void Light(int a) {\n  }\n};\nstruct Desk {\n  Lamp lamp;\n  Lamp* Top() {\n  }\n" \
       "  static Desk& Main() {\n  }\n  void Open(int a) {\n  }\n};\n"
OTHER = "struct Door {\n  void Open(int a) {\n  }\n  void Light(int a) {\n  }\n};\n"
OPEN, LIGHT = ("desk.h", "Desk::Open", "receiver_type"), ("desk.h", "Lamp::Light", "receiver_type")


@pytest.mark.parametrize(("body", "expected"), [
    ("Desk::Main().Open(1);", OPEN),
    ("Desk::Main().Top()->Light(1);", LIGHT),
    ("Desk::Main()\n      .Top()\n      ->Light(1);", LIGHT),
    ("Desk::Main().lamp.Light(1);", LIGHT),
    ("(*desk).Open(1);", OPEN),
    ("((Desk*)raw)->Open(1);", OPEN),
    ("(static_cast<Desk*>(raw))->Open(1);", OPEN),
    ("static_cast<Desk*>(raw)->Open(1);", OPEN),
    ("Shelf::Main().Lift(1);", ("shelf.h", "Shelf::Lift", "receiver_type")),
    ("Rack::Only().Lift(1);", ("rack.h", "Rack::Lift", "receiver_type")),
    ("Bench::Single().Lift(1);", ("bench.h", "Bench::Lift", "receiver_type")),
])
def test_call_behind_a_call_leads_to_the_class_of_the_value(body: str, expected: tuple[str, str, str]) -> None:
    graph = _graph({
        "main.cpp": f"void caller(Desk* desk, void* raw) {{\n  {body}\n}}\n", "desk.h": DESK, "other.h": OTHER,
        "single.h": "template <class T> struct Single {\n  static T& Main() {\n  }\n  void Lift(int a) {\n  }\n};\n",
        "shelf.h": "struct Shelf : Single<Shelf> {\n  void Lift(int a) {\n  }\n};\n",
        "sole.h": "template <class T> struct Sole {\n  typedef T Held;\n  static Held& Only() {\n  }\n};\n",
        "pool.h": "template <class U> struct Pool {\n  typedef U* Held;\n};\n",
        "mode.h": "struct Mode {\n  enum class Held : int {\n    kOn\n  };\n};\n",
        "bench.h": "struct Bench {\n  static Bench& Single() {\n  }\n  void Lift(int a) {\n  }\n};\n",
        "rack.h": "struct Rack : Sole<Rack> {\n  void Lift(int a) {\n  }\n};\n"})
    links = _links(graph)
    assert expected in links
    assert not [link for link in links if link[0] == "other.h"]


def test_unknown_value_with_a_function_of_that_name_is_name_only() -> None:
    graph = _graph({"main.cpp": "void caller() {\n  Outside(1).Open(1);\n}\n", "desk.h": DESK})
    assert _links(graph) == {("desk.h", "Desk::Open", "name_only")}


def _with_blocks(text: str, calls: list[str]) -> dict[str, Any]:
    """The same file with one block, which names its calls only up to the first bracket."""
    parsed = _parsed("main.cpp", text)
    function = parsed["functions"][0]
    block = {"node_id": "block", "function_id": function["function_id"], "function_name": function["name"],
             "block_kind": "statement", "start_line": 2, "end_line": 2, "calls": calls, "path": "main.cpp"}
    for call in parsed["calls"]:
        call["block"] = "block"
    return {**parsed, "cfg_nodes": [block], "cfg_edges": []}


@pytest.mark.parametrize(("body", "calls", "expected"), [
    ("Desk::Main().Open(1);", ["Desk::Main"], {"Desk::Main", "Desk::Open"}),
    ("(*desk).Open(1);", [], {"Desk::Open"}),
])
def test_block_that_cuts_names_at_the_first_bracket_keeps_every_call(
        body: str, calls: list[str], expected: set[str]) -> None:
    text = f"void caller(Desk* desk) {{\n  {body}\n}}\n"
    files = {"main.cpp": text, "desk.h": DESK}
    graph = synthesize_alternate_cpg(
        tree_sitter_files=[_with_blocks(text, calls), _parsed("desk.h", DESK)],
        read_declared_source=lambda path: files[path].encode(), source_files=sorted(files))
    assert {link[1] for link in _links(graph)} == expected


def test_name_behind_a_call_is_no_sink_by_itself() -> None:
    def sinks(body: str) -> list[str]:
        graph = _graph({"main.cpp": f"void caller() {{\n  {body}\n}}\n"})
        return [node["name"] for node in graph["nodes"] if node["node_kind"] == "sink"]
    assert sinks("system(line);") == ["system"]
    assert sinks("Outside(line).system(1);") == []


def test_closure_hangs_on_the_function_around_it_but_is_not_called() -> None:
    def function(name: str, first: int, last: int, **more: Any) -> dict[str, Any]:
        return {"function_id": f"{name}@{first}", "name": name, "qualified_name": name, "start_line": first,
                "end_line": last, "parameters": [], "evidence": {}, **more}
    graph = synthesize_alternate_cpg(tree_sitter_files=[{"path": "main.cpp", "language": "cpp", "functions": [
        function("Start", 1, 9, qualified_name="Desk::Start"),
        function("<anonymous@2>", 2, 8, closure=True),
        function("<anonymous@4>", 4, 5, closure=True, qualified_name="Desk::inner"),
        function("Run", 6, 7), function("<anonymous@12>", 12, 13, closure=True),
        function("Later", 20, 21)], "calls": [], "cfg_nodes": [], "cfg_edges": []}])
    names = {node["node_id"]: node["qualified_name"] for node in graph["nodes"]}
    edges = [edge for edge in graph["edges"] if edge["edge_subtype"] == "lambda_defined_in"]
    outer = "Desk::Start::<anonymous@2>"
    assert {(names[edge["source_id"]], names[edge["target_id"]]) for edge in edges} == {
        ("Desk::Start", outer), (outer, "Desk::inner")}
    assert {(edge["edge_kind"], edge["resolution_tier"], edge["exact"]) for edge in edges} == {
        ("REFERENCES", "syntactic_fallback", False)}
    assert not [edge for edge in graph["edges"] if edge["edge_kind"] == "CALLS"]


def test_reader_tells_a_closure_from_a_definition_without_a_name(monkeypatch: pytest.MonkeyPatch, tmp_path: Any) -> None:
    def entity(name: str, native_type: str, line: int) -> dict[str, Any]:
        return {"identity": name, "location": {"path": "main.cpp", "start_line": line, "end_line": line}, "payload": {
            "language": "cpp", "grammar_native_type": native_type, "cfg": {"function_id": name, "function_name": name}}}
    monkeypatch.setattr(alternate_cpg, "ShardSet", lambda *args: None)
    monkeypatch.setattr(alternate_cpg, "_located_entities", lambda *args, **more: [
        entity("Start", "function_definition", 1), entity("<anonymous@2>", "lambda_expression", 2),
        entity("<anonymous@9>", "function_definition", 9)])
    files: dict[str, dict[str, Any]] = {}
    for _, _, row in alternate_cpg._tree_sitter_ast_rows(
            tmp_path, {}, target_snapshot="0" * 64, dispositions=None, encoded=False):
        entry = files.setdefault("main.cpp", {"_fn_by_id": {}, "functions": [], "cfg_nodes": [], "cfg_edges": [],
                                              "_cfg_node_seen": set(), "_cfg_edge_seen": set()})
        alternate_cpg._add_ast_function(entry, row[-1], "main.cpp", "cpp")
    assert [one["name"] for one in files["main.cpp"]["functions"] if one.get("closure")] == ["<anonymous@2>"]
