"""The whole-program query pack on small programs that are built in the same container."""
from __future__ import annotations

import csv
import json
from pathlib import Path
import subprocess
import uuid

import pytest

from appsec_review.codeql.runtime import CodeQLImage, CodeQLImageResolver
from appsec_review.config import load_config
from appsec_review.container_runtime import profiles_from_settings
from appsec_review.reachability.export import load_export
from appsec_review.reachability.query import query
from appsec_review.reachability.tables import build_export

ROOT = Path(__file__).parents[1]
# With these flags glibc defines read, recv, fread and fgets inline in its headers: they have a body in the database.
BUILD = "g++ -O2 -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=2 -c main.cpp -o /tmp/main.o"
PROGRAM = """\
#include <cstdio>
#include <sys/socket.h>
#include <unistd.h>

int from_network(int s, char *out, size_t size) { return recv(s, out, size, 0); }
int from_file(int fd, char *out, size_t size) { return read(fd, out, size); }
size_t from_stream(FILE *f, char *out, size_t size) { return fread(out, 1, size, f); }
char *from_line(FILE *f, char *out, int size) { return fgets(out, size, f); }

struct Buffer { int recv(char *out, size_t size) { out[0] = 0; return size; } };
int own_recv(Buffer &b, char *out, size_t size) { return b.recv(out, size); }

int main(int argc, char **argv) {
  char buffer[64];
  Buffer b;
  return from_network(argc, buffer, argc) + from_file(argc, buffer, argc) + from_stream(stdin, buffer, argc)
      + (from_line(stdin, buffer, argc) != nullptr) + own_recv(b, buffer, argc);
}
"""

OWNERS = {
    "shared.h": """\
#pragma once
int leaf(int v);
inline int in_both(int v) { return leaf(v); }
int second(int fd);
""",
    "lost.inc": """\
  for (auto &[key, value] : table) {
    hook();
    recv(3, text, sizeof(text), 0);
    delete new Pooled;
    only_from_lost();
    argument_and_lost();
  }
""",
    "second.cpp": """\
#include <sys/socket.h>
#include "shared.h"
static int hidden(int v) { return leaf(v); }
struct Inner { char text[64]; };
struct Message { int id; Inner inner; };
struct Named : Message { char name[64]; };
Message receive(int fd) { Message m; recv(fd, m.inner.text, 64, 0); return m; }
Named *receive_named(int fd) { Named *m = new Named; recv(fd, m->name, 64, 0); return m; }
int constant(int fd) { char text[4]; recv(fd, text, 4, 0); return 1; }
int for_member() { return 1; }
struct Written {
  int n = for_member();
  int m;
  Written() : n(0), m(0) {}
  Written(const Written &other) : m(other.m) {}
};
struct Outer {
  struct Part { int v; };
  int take(const Part &part) { return part.v; }
};
int second(int fd) {
  Written one;
  Written two(one);
  return hidden(1) + in_both(2) + receive(fd).id + receive_named(fd)->id + constant(fd) + two.n + Outer().take({1});
}
""",
    "main.cpp": """\
#include <cstdlib>
#include <map>
#include <sys/socket.h>
#include "shared.h"
std::map<int, int> table;
char text[64];
void (*hook)();
int leaf(int v) { return v; }
static int hidden(int v) { return leaf(v); }
struct First { static int run() { return 1; } };
struct Second { static int run() { return 2; } };

template <class T> int known(int extra) {
  for (auto &[key, value] : table) extra += T::run();
  return extra;
}
template <class T> void shared() {
  for (auto &[key, value] : table) { recv(3, text, sizeof(text), 0); T::run(); }
}

int routes() {
  auto handler = [](int fd) {
    auto inner = [](int v) { return leaf(v); };
    return inner(fd);
  };
  auto any = [](auto v) { return leaf(v); };
  struct Local { int go() { return leaf(1); } };
  auto left = [](int v) { return leaf(v); }; auto right = [](int v) { return leaf(v); };
  return handler(1) + any(2) + Local().go() + left(1) + right(1);
}

struct Pooled {
  static void *operator new(std::size_t size) { return std::malloc(size); }
  static void operator delete(void *p) { std::free(p); }
};
template <void (*F)()> struct Runs { static void run() { F(); } };
template <void (*F)()> struct Holds { static constexpr int size = 1; };
void only_from_lost() {}
void argument_and_lost() {}
void argument_of_two() {}
void argument_of_one() {}
void never_called() {
  Runs<argument_and_lost>::run();
  Runs<argument_of_two>::run();
  Runs<argument_of_one>::run();
}
int held() { return Holds<argument_of_two>::size; }
void around_lost() {
#include "lost.inc"
}

int main() {
  shared<First>();
  shared<Second>();
  around_lost();
  return known<First>(1) + known<Second>(2) + routes() + hidden(1) + in_both(1) + second(3);
}
""",
    "broken.cpp": "int broken() { return missing; }\n",
    "never.cpp": """\
#include <typeinfo>
struct Name { char text[8]; Name() { text[0] = 0; } };
struct Less {};
struct LessValue { LessValue(Less) {} };
LessValue adapt(Less less) { return LessValue(less); }
struct Shape { virtual ~Shape() {} };
Shape shape;
Shape &any_shape() { return shape; }
int number() { return 1; }
int wanted(int v) { return v; }
int named() { return 1; }
int checked() noexcept { return 1; }
int twice() noexcept { return 2; }
int deduced() { return 1; }
int in_lambda() { return 1; }
constexpr int asserted() { return 3; }
constexpr int chosen() { return 4; }
constexpr int constant() { return 5; }
template <class T> concept Wanted = requires(T value) { wanted(value); };

int evaluated(int (*hook)()) {
  Less less;
  __decltype(adapt(less)) value(less);
  static_assert(asserted() == 3);
  decltype(&named) pointer = nullptr;
  decltype(auto) result = deduced();
  decltype([] { return in_lambda(); }) made;
  if constexpr (chosen() == 4) result += made();
  constexpr int fixed = constant();
  result += sizeof(Name().text) + noexcept(checked()) + noexcept(hook()) + noexcept(twice()) + twice();
  return result + fixed + (typeid(number()) == typeid(any_shape())) + Wanted<int> + (pointer == nullptr);
}
""",
    "never.c": """\
int length(void) { return 3; }
int row(void) { return 0; }
int size(void) { return 1; }
int measure(void) {
  int rows[2][length()];
  return sizeof(rows[row()]) + sizeof(size()) + sizeof(int[length()]);
}
""",
}
# g++ writes `long unsigned int` for this type and accepts the assertion. CodeQL writes `unsigned long`, so it takes the other branch.
MISJUDGED = {
    "main.cpp": """\
#include <string_view>
#include <sys/socket.h>
template <class T> constexpr bool is_long() {
  return std::string_view(__PRETTY_FUNCTION__).find("long unsigned int") != std::string_view::npos;
}
static_assert(is_long<unsigned long>());
int runs();
int stays_out();
template <class T> int chosen() {
  if constexpr (is_long<T>()) return runs();
  else return stays_out();
}
int main() { char text[4]; return recv(3, text, 4, 0) + chosen<unsigned long>(); }
""",
    "other.cpp": "int runs() { return 1; }\nint stays_out() { return 2; }\nint unused() { return 3; }\n",
}
MISJUDGED_BUILD = "g++ -std=c++17 -c main.cpp -o /tmp/main.o && g++ -c other.cpp -o /tmp/other.o"

OWNERS_BUILD = "g++ -std=c++17 -c main.cpp -o /tmp/main.o && g++ -std=c++17 -c second.cpp -o /tmp/second.o"
OWNERS_BUILD += " && (g++ -c broken.cpp -o /tmp/broken.o || true)"
OWNERS_BUILD += " && g++ -std=c++20 -c never.cpp -o /tmp/never.o && gcc -c never.c -o /tmp/never_c.o"
QUERIES = {"functions": ["functions", "same_function"], "calls": ["calls", "compile_time"], "roots": ["roots"], "gaps": [
               "gaps", "files", "compile_time", "faulty_classes", "damage", "place_classes", "named_types", "class_parts",
               "class_functions", "result_types", "parameter_types", "template_heads", "default_calls", "command_macros", "namespaces",
               "includes", "declared_in", "linkages", "class_declarations", "member_definitions", "undefined"],
           "inputs": ["inputs"], "input_returned": ["input_returned"]}


def _available(reference: str) -> bool:
    return subprocess.run(["docker", "image", "inspect", reference], capture_output=True, check=False).returncode == 0


def codeql_image(tmp_path: Path) -> CodeQLImage:
    """CodeQL with a C++ compiler."""
    config = load_config(ROOT / "appsec-review.toml")
    settings = config.job("job_codeql_analysis").typed_settings
    assert settings is not None
    native = profiles_from_settings(config.job("job_project_build").settings["profiles"])["native"]
    if not (_available(settings.source_image_tag) and _available(native.tag)):
        pytest.skip("the CodeQL image or the C++ build image is not on this machine")
    return CodeQLImageResolver(
        repository_root=ROOT, metadata_root=tmp_path / "metadata", settings=settings, releases=config.review_policy.releases,
    ).resolve(build_image_tag=native.tag, build_image_id=native.image_id, runtime_user="1000:1000")[0]


class Results:
    """The result tables of a program: the folder, and each table as rows."""

    def __init__(self, tmp_path: Path, files: dict[str, str], build: str, queries: dict[str, list[str]], timeout: int) -> None:
        image = codeql_image(tmp_path)
        self.folder = tmp_path / "work"
        (self.folder / "source").mkdir(parents=True)
        (self.folder / "results").mkdir()
        for path, text in files.items():
            (self.folder / "source" / path).parent.mkdir(parents=True, exist_ok=True)
            (self.folder / "source" / path).write_text(text)
        (self.folder / "source" / "build.sh").write_text(build + "\n")
        script = """set -e
cd /work
/opt/codeql/codeql database create db --language=cpp --source-root=source --command='sh build.sh' --ram=3000 --threads=2
"""
        for name, tables in queries.items():
            script += (f"/opt/codeql/codeql query run --common-caches=/work/cache --ram=3000 --threads=2 --database=db "
                       f"--output={name}.bqrs /pack/{name}.ql\n")
            for table in tables:
                script += (f"/opt/codeql/codeql bqrs decode --format=csv --result-set={table} "
                           f"--output=results/{name}.{table}.csv {name}.bqrs\n")
        container = f"live-program-calls-{uuid.uuid4().hex[:8]}"
        try:
            result = subprocess.run(
                ["docker", "run", "--rm", "--name", container, "--network", "none", "--memory", "5g", "--memory-swap", "5g", "--cpus", "2",
                 "--user", "1000:1000", "-e", "HOME=/tmp", "-v", f"{self.folder}:/work",
                 "-v", f"{ROOT / 'rules/codeql-program-calls/cpp'}:/pack:ro", "--entrypoint", "sh", image.image_id, "-c", script],
                capture_output=True, text=True, timeout=timeout, check=False)
        finally:
            subprocess.run(["docker", "kill", container], capture_output=True, check=False)
        assert result.returncode == 0, result.stdout[-3000:] + result.stderr[-3000:]
        for name in queries:
            (self.folder / "results" / f"{name}.json").write_text('{"exit_code": 0}')

    def rows(self, name: str, table: str = "") -> list[dict[str, str]]:
        with (self.folder / "results" / f"{name}.{table or name}.csv").open(encoding="utf-8", newline="") as stream:
            return list(csv.DictReader(stream))


@pytest.mark.time_budget(900, reason="builds a CodeQL database and compiles two queries of the pack")
def test_live_input_functions_with_a_body_in_a_hardened_header_are_inputs(tmp_path: Path) -> None:
    rows = Results(tmp_path, {"main.cpp": PROGRAM}, BUILD, {name: QUERIES[name] for name in ("inputs", "functions")}, 850).rows
    bodies = {row["name"] for row in rows("functions") if row["has_body"] == "true" and row["path"].endswith((".h", ".hpp"))}
    assert bodies & {"read", "recv", "fread", "fgets"}, "the headers weren't hardened, so this shows nothing"
    inputs = {(row["function_key"].rpartition(":")[2].split("(")[0], row["api"], row["kind"]) for row in rows("inputs")
              if row["path"].endswith("main.cpp")}
    assert {(function, kind) for function, _, kind in inputs} >= {
        ("from_network", "network"), ("from_file", "file"), ("from_stream", "file"), ("from_line", "file")}, inputs
    assert not [row for row in inputs if row[0] == "own_recv"]


DISPATCH = {"main.cpp": """\
#include <algorithm>
#include <iterator>
struct Task { virtual ~Task() {} virtual void run() = 0; virtual int size() { return 0; } };
struct Fast : Task { void run() override {} };
struct Slow : Task { void run() override {} int size() override { return 1; } };
struct Slower : Slow { void run() override {} };
struct Mixin { virtual void mix() {} virtual ~Mixin() {} };
struct Mixed : Slow, Mixin { void mix() override {} };
struct Outside { virtual void nobody() = 0; };
struct Made { Made() { hook(); } virtual void hook() {} };
struct MadeMore : Made { void hook() override {} };
template <class T> struct Box { virtual void put(T) = 0; };
template <class T> struct Shelf : Box<T> { void put(T) override {} };
void any(Task *t) { t->run(); }
void slow(Slow *t) { t->run(); }
void slow_size(Slow &t) { t.size(); }
void fast(Fast *t) { t->size(); }
void cast(Task *t) { static_cast<Slower *>(t)->run(); }
void value() { Slow s; s.run(); }
void across(Slow *s) { dynamic_cast<Mixin *>(s)->mix(); }
void outside(Outside *o) { o->nobody(); }
void put(Box<int> *b) { b->put(1); }
void remove(Slow *s) { delete s; }
Shelf<int> shelf;
Shelf<char> other_shelf;
struct Finder { virtual int find(int) { return 0; } };
struct Quick : Finder { int find(int) override { return 1; } int find(const char *) { return 2; } };
void find(Finder *f) { f->find(1); }
struct Part { bool broken() const { return !this; } bool empty() const { return !this; } };
bool all_whole(Part (&parts)[2]) {
  return std::none_of(std::begin(parts), std::end(parts), [](const Part &part) { return part.broken(); });
}
bool all_full(Part (&parts)[2]) {
  return std::none_of(std::begin(parts), std::end(parts), [](const auto &part) { return part.empty(); });
}
"""}


@pytest.mark.time_budget(900, reason="builds a CodeQL database and compiles two queries of the pack")
def test_live_a_virtual_call_runs_what_the_type_of_its_object_allows(tmp_path: Path) -> None:
    results = Results(tmp_path, DISPATCH, "g++ -std=c++17 -c main.cpp -o /tmp/main.o",
                      {name: QUERIES[name] for name in ("calls", "functions")}, 850)
    name = {row["function_key"]: row["signature"] for row in results.rows("functions")}
    found: dict[str, set[str]] = {}
    for row in results.rows("calls"):
        assert row["kind"] != "unresolved_virtual"
        if row["kind"] == "virtual" and row["path"] == "main.cpp":
            found.setdefault(name[row["caller_key"]].partition("(")[0], set()).add(name[row["callee_key"]].partition("(")[0])
    assert found == {
        "any": {"Fast::run", "Slow::run", "Slower::run"}, "slow": {"Slow::run", "Slower::run"}, "slow_size": {"Slow::size"},
        "fast": {"Task::size"}, "cast": {"Slower::run"}, "value": {"Slow::run"}, "across": {"Mixin::mix", "Mixed::mix"},
        "outside": {"Outside::nobody"}, "put": {"Shelf<int>::put"}, "remove": {"Slow::~Slow", "Slower::~Slower", "Mixed::~Mixed"},
        "Made::Made": {"Made::hook"}, "find": {"Finder::find", "Quick::find"}}
    signatures = {name[row["callee_key"]] for row in results.rows("calls") if row["kind"] == "virtual"}
    assert "Quick::find(int)" in signatures and "Quick::find(char const*)" not in signatures

    # A call in a lambda that a library's algorithm runs is found behind the function that calls the algorithm.
    below: dict[str, set[str]] = {}
    for row in results.rows("calls"):
        if row["kind"] in ("direct", "lambda"):
            below.setdefault(name[row["caller_key"]], set()).add(name[row["callee_key"]])
    for start, end in (("all_whole", "Part::broken() const"), ("all_full", "Part::empty() const")):
        found_below = {signature for signature in below if signature.startswith(start + "(")}
        assert len(found_below) == 1
        while more := set().union(*(below.get(signature, set()) for signature in found_below)) - found_below:
            found_below |= more
        assert end in found_below


BROKEN_CLASS = {
    "shape.h": """\
struct Shape : Base { void draw(); };
struct Round : Shape { void draw(); };
""",
    "shape.cpp": """\
struct Base { virtual void draw() {} virtual ~Base() {} };
#include "shape.h"
struct Plain { void draw(); };
void Shape::draw() {}
void Round::draw() {}
void Plain::draw() {}
""",
    "broken.cpp": "#include \"shape.h\"\nint other() { return 1; }\n",
}


@pytest.mark.time_budget(900, reason="builds a CodeQL database and compiles two queries of the pack")
def test_live_members_of_a_class_in_a_file_with_errors_are_named(tmp_path: Path) -> None:
    results = Results(tmp_path, BROKEN_CLASS, "g++ -c shape.cpp -o /tmp/shape.o && (g++ -c broken.cpp -o /tmp/broken.o || true)",
                      {name: QUERIES[name] for name in ("functions", "gaps")}, 850)
    errors = {row["path"] for row in results.rows("gaps") if row["kind"] == "compile_error"}
    assert "shape.h" in errors and "shape.cpp" not in errors
    name = {row["function_key"]: row["name"] for row in results.rows("functions") if row["has_body"] == "true"}
    found = {(name[row["function_key"]], row["path"]) for row in results.rows("gaps", "faulty_classes") if row["function_key"] in name}
    assert {("Shape::draw", "shape.h"), ("Round::draw", "shape.h")} <= found
    assert not {function for function, _ in found} & {"Plain::draw", "Base::draw"}


@pytest.mark.time_budget(1500, reason="builds a CodeQL database and compiles six queries of the pack")
def test_live_every_call_has_its_function_and_no_other(tmp_path: Path) -> None:
    results = Results(tmp_path, OWNERS, OWNERS_BUILD, QUERIES, 1400)
    here = [row for row in results.rows("functions") if not row["path"].startswith("/")]
    keys: dict[str, set[str]] = {}
    for row in here:
        keys.setdefault(row["signature"], set()).add(row["function_key"])
    calls = [(row["caller_key"], row["callee_key"], row["kind"]) for row in results.rows("calls")]

    def key(signature: str) -> str:
        (result,) = keys[signature]
        return result

    def callers(signature: str) -> set[str]:
        return {caller for caller, callee, _ in calls if callee == key(signature)}

    # The loop over a structured binding has no function in the database. A variable that it uses tells which one it is.
    assert callers("First::run()") - callers("Second::run()") == {key("known<First>(int)")}
    assert callers("Second::run()") - callers("First::run()") == {key("known<Second>(int)")}
    # Without such a variable the functions of the template share one row, and only that one makes the calls.
    (loop,) = keys["shared::shared_code()"]
    assert callers("First::run()") & callers("Second::run()") == {loop}
    assert {(caller, kind) for caller, callee, kind in calls if callee == loop} == {
        (key("shared<First>()"), "shared_code"), (key("shared<Second>()"), "shared_code")}
    assert [row["line"] for row in results.rows("inputs") if row["function_key"] == loop] == ["18"]

    # One function has one key, also if two files compile it. Two functions with one name have two.
    assert callers("in_both(int)") == {key("main()"), key("second(int)")}
    assert callers("leaf(int)") >= {key("in_both(int)")} | keys["hidden(int)"] and len(keys["hidden(int)"]) == 2

    # Lambdas and members of local classes have rows, with a name that says where they are.
    bodies = {(row["signature"], row["start_line"]) for row in here if row["has_body"] == "true" and "routes::" in row["signature"]}
    assert bodies >= {("routes::lambda_22(int) const", "22"), ("routes::lambda_22::lambda_23(int) const", "23"),
                      ("routes::lambda_26<int>(int) const", "26"), ("routes::Local::go()", "27"), ("routes::lambda_28(int) const", "28")}
    assert len(keys["routes::lambda_28(int) const"]) == 2
    assert callers("leaf(int)") >= {key("routes::Local::go()"), key("routes::lambda_22::lambda_23(int) const"),
                                    *keys["routes::lambda_28(int) const"]}
    assert key("routes()") not in callers("leaf(int)")

    # A copy constructor that doesn't name the member runs its initialiser. The other one sets the member itself, so its row is
    # one too many: an initialiser counts for every constructor.
    assert callers("for_member()") == {key("Written::Written(Written const&)"), key("Written::Written()")}
    # A type in a key has no `public`, so a declared entry with this parameter is found.
    assert callers("Outer::take(Outer::Part const&)") == {key("second(int)")}

    # What is never evaluated calls nothing. One call that does run is enough to keep the function.
    never = ("Name::Name()", "adapt(Less)", "number()", "wanted(int)", "named()", "checked()", "asserted()", "size()")
    assert {signature: callers(signature) for signature in never} == dict.fromkeys(never, set())
    here_too = ("LessValue::LessValue(Less)", "any_shape()", "twice()", "deduced()", "chosen()", "constant()")
    assert not [signature for signature in here_too if key("evaluated(int ()(*))") not in callers(signature)]
    assert callers("in_lambda()") and callers("row()") == {key("measure()")}
    assert not [row for row in calls if row[0] == key("evaluated(int ()(*))") and row[2].startswith("unresolved")]
    counted = {(row["context"], row["left_out"]) for row in results.rows("calls", "compile_time")}
    assert counted == {*((name, "true") for name in ("sizeof", "decltype", "static_assert", "noexcept_operator", "typeid")),
                       ("if_constexpr", "false"), ("constexpr_variable", "false")}

    # The program computes the size of `int[length()]`, and the database has no call for it. That is a gap of the file.
    assert [(row["path"], row["line"]) for row in results.rows("gaps") if row["kind"] == "size_not_recorded"] == [("never.c", "6")]

    # What is written into a member of the returned object is handed back.
    returned = {(row["function_key"], row["output"]) for row in results.rows("input_returned")}
    assert returned >= {(key("receive(int)"), "return"), (key("receive_named(int)"), "return")}
    assert not [output for function, output in returned if function == key("constant(int)")]

    # The compiler also reports an error without a place. It is about this file too, and not about the whole program.
    assert {row["path"] for row in results.rows("gaps") if row["kind"] == "compile_error"} == {"broken.cpp"}

    # Nothing tells the function of a loop in an included file. It may run anything, so nothing is ruled out.
    outside = {row["detail"]: row["path"] for row in results.rows("gaps") if row["kind"] == "code_without_function"}
    lost = {function for function, path in outside.items() if path == "lost.inc"}
    assert lost >= {"", key("Pooled::operator new(unsigned long)"), key("Pooled::operator delete(void*)"), key("only_from_lost()")}
    # `Runs<f>` has a function that hands `f` on. That says nothing about a lost call of `f`, or about `Holds<f>`, which has none.
    assert key("argument_and_lost()") in lost
    assert key("argument_of_two()") in outside
    assert callers("argument_of_one()") and key("argument_of_one()") not in outside
    assert [row["line"] for row in results.rows("inputs") if not row["function_key"]] == ["3"]
    export, store, answers = tmp_path / "export", tmp_path / "store", tmp_path / "answers"
    manifest = build_export(results.folder / "results", export, database_sha256="d" * 64, source_root=results.folder / "source")
    assert manifest["source_files"]["functions_without_a_row"] == 0
    assert set(manifest["compile_time"]["kept"]) == {"if_constexpr", "constexpr_variable"}
    load_export(export, store, build="live")
    line = next(row["start_line"] for row in here if row["signature"] == "only_from_lost()")
    query([store], [{"item": "lost", "path": "main.cpp", "line": int(line)}], answers)
    assert json.loads(answers.read_text())["result"] == "unknown"


DAMAGED = {
    "table.h": """\
enum class Kind { ONE, TWO, COUNT };
int kept(); int in_other_function(); int outside_region(); int in_case(); int in_default(); int after_check(); int after_type();
int lost_argument(int); int lost_receiver(); int in_macro(int);
template <bool> struct FAILED; template <> struct FAILED<true> {};
#define CHECK(e) typedef char check_[sizeof(FAILED<(bool)(e)>)]
template <int> struct Checked {};
#define CHECK_TYPE(e) typedef Checked<sizeof(FAILED<(bool)(e)>)> checked_
#define COUNTED(x) in_macro(x)
struct Made { Made(); ~Made(); };
struct Table { int sizes[Kind::COUNT] = {}; int other; };
int in_then(); int in_else();
namespace open_one { int lost_there(int); }
""",
    "closed.h": "namespace closed_one { int lost_argument(int); int lost_there(int); }\n",
    "use.cpp": """\
#include "table.h"
#include "closed.h"
int use(Table& table) { int first = kept(); return first + lost_argument(table.sizes[0]); }
int use_macro(Table& table) { return COUNTED(table.sizes[1]); }
template <class T> int wrap(T value) { return lost_receiver(); }
void use_template(Table& table) { wrap(table.sizes); }
int named() { return sizeof(&outside_region); }
Table& find();
int branches(Table& table) { if (table.sizes[2]) { return in_then(); } else { return in_else(); } }
int use_other(Table& table) { using namespace open_one; return lost_there(table.sizes[3]); }
#include <sys/socket.h>
int main() { char text[4]; return recv(3, text, 4, 0) + use(find()) + use_macro(find()) + branches(find()) + use_other(find()); }
""",
    "cases.cpp": """\
#include "table.h"
int cases(int value) {
  switch (value) {
    case Kind::ONE: return in_case();
    default: return in_default();
  }
}
int next() { return sizeof(&in_other_function); }
""",
    "check.cpp": """\
#include "table.h"
int number();
int check() {
  CHECK(number() == 3);
  Made made;
  return after_check();
}
int check_type() { CHECK_TYPE(number() == 3); return after_type(); }
""",
    "bodies.cpp": """\
#include "table.h"
#include "closed.h"
int kept() { return 1; }
int in_other_function() { return 2; }
int outside_region() { return 3; }
int in_case() { return 4; }
int in_default() { return 5; }
int after_check() { return 6; }
int after_type() { return 11; }
int lost_argument(int) { return 7; }
int lost_receiver() { return 8; }
int in_macro(int) { return 9; }
int unused() { return 10; }
int in_then() { return 12; }
int in_else() { return 13; }
int open_one::lost_there(int) { return 14; }
int closed_one::lost_argument(int) { return 15; }
int closed_one::lost_there(int) { return 16; }
Made::Made() { lost_receiver(); }
Made::~Made() { lost_receiver(); }
""",
}
DAMAGED_BUILD = "for name in use cases check bodies; do g++ -std=c++17 -c $name.cpp -o /tmp/$name.o || true; done"


@pytest.mark.time_budget(1500, reason="builds a CodeQL database and compiles eight queries of the pack")
def test_live_only_what_an_error_can_hide_stays_unknown(tmp_path: Path) -> None:
    results = Results(tmp_path, DAMAGED, DAMAGED_BUILD,
                      {**QUERIES, "input_parameters": ["input_parameters"],
                       "shapes": ["shapes", "unresolved", "callbacks", "exports"]}, 1400)
    name = {row["function_key"]: row["name"] for row in results.rows("functions")}
    called = {name[row["callee_key"]] for row in results.rows("calls") if not row["path"].startswith("/")}
    # The whole expression around a use of the member is lost, in a file without a message about it. After a bad label, no
    # call is.
    assert {"kept", "in_case", "in_default", "after_check", "after_type"} <= called
    assert not {"lost_argument", "in_macro"} & called, "the database now has these calls, so this shows nothing"
    damage = {(row["path"], row["region"], row["first"]) for row in results.rows("gaps", "damage")}
    assert {("table.h", "class", "10"), ("use.cpp", "function", "3"), ("use.cpp", "function", "4"), ("use.cpp", "function", "6"),
            ("cases.cpp", "function", "2"), ("check.cpp", "function", "3"),
            ("check.cpp", "function", "8")} <= damage
    export, store, answers = tmp_path / "export", tmp_path / "store", tmp_path / "answers"
    (tmp_path / "files.txt").write_text("".join(f"{path}\n" for path in DAMAGED if path.endswith(".cpp")))
    manifest = build_export(results.folder / "results", export, database_sha256="d" * 64, source_root=results.folder / "source",
                            compile_lists=[tmp_path / "files.txt"], source_archive=results.folder / "db" / "src.zip")
    assert manifest["complete"] and manifest["source_files"]["files_with_errors_that_count_whole"] == 0
    load_export(export, store, build="live")
    lines = {line.split("(")[0].split()[-1]: number for number, line in enumerate(DAMAGED["bodies.cpp"].splitlines(), 1) if "{" in line}
    query([store], [{"item": item, "path": "bodies.cpp", "line": line} for item, line in lines.items()], answers)
    states = {row["item"]: row["result"] for row in map(json.loads, answers.read_text().splitlines())}
    # The database can keep the calls of the branches, or lose them with the condition.
    assert "not_reachable" not in {states.pop("in_then"), states.pop("in_else")}
    assert states == {
        "kept": "reachable", "lost_argument": "unknown", "in_macro": "unknown", "lost_receiver": "unknown",
        "in_case": "unknown", "in_default": "unknown", "after_check": "unknown", "after_type": "unknown",
        "Made::Made": "unknown", "Made::~Made": "unknown", "open_one::lost_there": "unknown",
        # The lost code can't mean these, because nothing opens their namespace there.
        "closed_one::lost_argument": "not_reachable", "closed_one::lost_there": "not_reachable",
        # Their names are in the files with errors, but not in the code that an error can have changed.
        "in_other_function": "not_reachable", "outside_region": "not_reachable", "unused": "not_reachable"}


# `kit_start` is all that shows a prebuilt library. `src/item.cpp` has another function with that name.
PREBUILT = {
    "vendor/kit/api.h": """\
#include "detail.h"
extern "C" int kit_start(int);
inline int in_api() { return 1; }
int on_data(int);
struct App { int handle(int); };
class Peer { friend int on_peer(Peer &); };
template <class T> int convert(T);
template <class T> int measure(T);
struct Port {
  template <class T> int operator()(T);
  template <class T> operator T();
};
""",
    "vendor/kit/detail.h": """\
inline int in_detail() { return 2; }
template <class T> struct Keep { int hold() { return 3; } };
""",
    "vendor/only/json.h": "inline int in_json() { return 4; }\n",
    "include/item.h": """\
struct Item { int run(); };
inline int in_item() { return 5; }
class Held { Held(const Held &); Held &operator=(const Held &); virtual int pure() = 0; };
""",
    "include/broken.h": """\
int broken( ;
""",
    "include/made.h": """\
struct Made { Made(int); };
struct Maker { typedef Made Out; Out give(); };
""",
    "include/mixed.h": """\
struct Mixed { int go(); };
inline int in_mixed() { return 8; }
template <class T> struct Bag { int used() { return 1; } int idle() { return 2; } operator T() { return T(); } static int lost(T); };
struct Solid { Solid() = default; Solid(int) = delete; Solid(const Solid &); ~Solid(); virtual int later(); };
int nowhere(int);
template <class T> int free_idle(T) { return 3; }
template <class T> int free_lost(T);
template <class T> struct Never { int in_class() { return 4; } int far(T); int gone(); };
template <class T> int Never<T>::far(T) { return 5; }
""",
    "include/parse.h": """\
struct Parser { int run(); };
inline int in_parse() { return 11; }
template <class T> int parse(T) { return 12; }
template <> int parse<char>(char);
""",
    "include/shape.h": """\
struct Shape { virtual ~Shape() = 0; virtual int area() = 0; int sides(); };
inline int in_shape() { return 13; }
""",
    "src/item.cpp": """\
#include "../include/item.h"
#include "../include/made.h"
#include "../include/mixed.h"
#include "../include/parse.h"
#include "../include/shape.h"
static int kit_start(int value) { return value; }
int Item::run() { return kit_start(6); }
Made::Made(int) {}
int unused() { return 7 + Bag<int>().used(); }
int Mixed::go() { return 9; }
int Parser::run() { return 14; }
int Shape::sides() { return 15; }
""",
    "src/main.cpp": """\
#include "../include/item.h"
#include "../vendor/only/json.h"
#include "../vendor/kit/api.h"
extern "C" int kit_start(int);
int never() { return Keep<Item>().hold() + Keep<int>().hold(); }
int main() { return kit_start(1) + Item().run(); }
int on_data(int value) { return value; }
int App::handle(int value) { return value; }
int on_peer(Peer &) { return 10; }
template <> int convert<int>(int value) { return value; }
template <class T> int measure(T value) { return value; }
template int measure<int>(int);
template <> int Port::operator()<int>(int value) { return value; }
template <> Port::operator int() { return 16; }
""",
    "src/wide.cpp": """\
#include "../include/made.h"
#include "../include/broken.h"
Maker::Out Maker::give() { return 3; }
""",
}
PREBUILT_BUILD = "for name in item main wide; do g++ -std=c++17 -c src/$name.cpp -o /tmp/$name.o || true; done"


@pytest.mark.time_budget(1500, reason="builds a CodeQL database and compiles eight queries of the pack")
def test_live_a_library_may_call_what_is_in_headers_that_nothing_shows_to_be_the_programs(tmp_path: Path) -> None:
    results = Results(tmp_path, PREBUILT, PREBUILT_BUILD,
                      {**QUERIES, "input_parameters": ["input_parameters"],
                       "shapes": ["shapes", "unresolved", "callbacks", "exports"]}, 1400)

    def pairs(table: str) -> set[tuple[str, ...]]:
        return {tuple(row.values()) for row in results.rows("gaps", table)}

    assert {("src/main.cpp", "vendor/kit/api.h"), ("vendor/kit/api.h", "vendor/kit/detail.h")} <= pairs("includes")
    assert {path for key, path in pairs("declared_in") if "kit_start" in key} == {"src/main.cpp", "vendor/kit/api.h"}
    assert sorted(kind for key, kind in pairs("linkages") if "kit_start" in key) == ["c", "internal"]
    assert {("Item", "include/item.h"), ("Keep", "vendor/kit/detail.h")} <= pairs("class_declarations")
    assert {path for path, source in pairs("member_definitions") if source == "src/item.cpp"} == {
        "include/item.h", "include/made.h", "include/mixed.h", "include/parse.h", "include/shape.h"}
    # A template has its body, also if no code uses it. Nobody has to write a defaulted, deleted or pure virtual function,
    # or a private one that copies. But every derived object runs a pure virtual destructor.
    undefined = {(path, signature.rpartition("(")[0].rpartition("::")[2]) for path, signature in pairs("undefined")}
    assert {name for path, name in undefined if path == "include/mixed.h"} == {
        "lost", "Solid", "~Solid", "later", "nowhere", "free_lost<T>", "gone"}
    assert {name for path, name in undefined if path == "include/shape.h"} == {"~Shape"}
    assert {name for path, name in undefined if path == "include/parse.h"} == {"parse<char>"}
    assert {name for path, name in undefined if path in ("vendor/kit/api.h", "vendor/kit/detail.h", "include/item.h")} == {
        "kit_start", "convert<T>", "operator()<T>", "operator T<T>"}
    assert {path for key, path in pairs("declared_in") if ":measure<int>(" in key} == {"vendor/kit/api.h"}
    assert {path for key, path in pairs("declared_in") if key.endswith((":on_data(int)", ":App::handle(int)", ":on_peer(Peer &)"))} == {
        "vendor/kit/api.h"}
    assert sum("on_peer" in key for key, _ in pairs("declared_in")) == 1
    # The file has no error of its own, and nothing in it names the class that this `return` makes.
    assert "src/wide.cpp" in {row["path"] for row in results.rows("gaps", "place_classes")}
    export, store, answers = tmp_path / "export", tmp_path / "store", tmp_path / "answers"
    (tmp_path / "files.txt").write_text("".join(f"{path}\n" for path in PREBUILT if path.endswith(".cpp")))
    manifest = build_export(results.folder / "results", export, database_sha256="d" * 64, source_root=results.folder / "source",
                            compile_lists=[tmp_path / "files.txt"], source_archive=results.folder / "db" / "src.zip")
    assert manifest["complete"]
    load_export(export, store, build="live")
    places = {"in_api": ("vendor/kit/api.h", 3), "in_detail": ("vendor/kit/detail.h", 1), "in_json": ("vendor/only/json.h", 1),
              "in_item": ("include/item.h", 2), "in_mixed": ("include/mixed.h", 2), "in_parse": ("include/parse.h", 2), "in_shape": ("include/shape.h", 2),
              "Made": ("src/item.cpp", 8), "unused": ("src/item.cpp", 9),
              "on_data": ("src/main.cpp", 7), "handle": ("src/main.cpp", 8), "on_peer": ("src/main.cpp", 9), "convert": ("src/main.cpp", 10),
              "measure": ("src/main.cpp", 11), "call": ("src/main.cpp", 13), "to_int": ("src/main.cpp", 14)}
    query([store], [{"item": item, "path": path, "line": line} for item, (path, line) in places.items()], answers)
    assert {row["item"]: row["result"] for row in map(json.loads, answers.read_text().splitlines())} == {
        "in_api": "unknown", "in_detail": "unknown", "in_json": "unknown", "in_item": "not_reachable", "in_mixed": "unknown",
        "in_parse": "unknown", "in_shape": "unknown", "Made": "unknown", "unused": "not_reachable", "on_data": "unknown", "handle": "unknown",
        "on_peer": "unknown", "convert": "unknown", "measure": "unknown", "call": "unknown", "to_int": "unknown"}
    # The library can't have made the instance for `Item`.
    with_gap = {row[4] for row in map(json.loads, (export / "gaps.jsonl").read_text().splitlines())}
    instances = {row[9]: row[0] in with_gap for row in map(json.loads, (export / "functions.jsonl").read_text().splitlines())
                 if row[9] and "::hold(" in row[9] and row[5]}
    assert sorted(instances.values()) == [False, True] and all("Item" in name for name, gap in instances.items() if not gap)


@pytest.mark.time_budget(1500, reason="builds a CodeQL database and compiles eight queries of the pack")
def test_live_a_failed_assertion_can_hide_a_call_that_runs(tmp_path: Path) -> None:
    results = Results(tmp_path, MISJUDGED, MISJUDGED_BUILD,
                      {**QUERIES, "input_parameters": ["input_parameters"],
                       "shapes": ["shapes", "unresolved", "callbacks", "exports"]}, 1400)
    called = {row["callee_key"].rpartition(":")[2] for row in results.rows("calls") if row["path"] == "main.cpp"}
    assert "stays_out()" in called and "runs()" not in called, "CodeQL now decides like the compiler, so this shows nothing"
    # The assertion is the only error with a place, and no code is damaged. The gap of the file is all that keeps `runs()` in.
    errors = [row for row in results.rows("gaps") if row["kind"] == "compile_error"]
    assert {(row["path"], row["line"]) for row in errors if int(row["line"]) > 0} == {("main.cpp", "6")}
    # System headers have such rows of their own, for example `wchar.h`.
    assert not [row for row in results.rows("gaps") if row["kind"] == "code_without_function" and row["path"] in MISJUDGED]
    export, store, answers = tmp_path / "export", tmp_path / "store", tmp_path / "answers"
    (tmp_path / "files.txt").write_text("".join(f"{path}\n" for path in MISJUDGED))
    manifest = build_export(results.folder / "results", export, database_sha256="d" * 64, source_root=results.folder / "source",
                            compile_lists=[tmp_path / "files.txt"], source_archive=results.folder / "db" / "src.zip")
    assert manifest["complete"]
    load_export(export, store, build="live")
    query([store], [{"item": name, "path": "other.cpp", "line": line} for line, name in enumerate(("runs", "stays_out", "unused"), 1)],
          answers)
    states = {row["item"]: (row["result"], *row["reasons"]) for row in map(json.loads, answers.read_text().splitlines())}
    assert states == {"runs": ("unknown", "callers_not_recorded"), "stays_out": ("reachable",), "unused": ("not_reachable",)}
