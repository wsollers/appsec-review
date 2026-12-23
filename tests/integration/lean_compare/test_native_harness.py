"""The comparison on small C++ functions, in the Lean and native containers.

Only the sanitizer builds can show these: the unit tests cannot compile the harness.
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

from appsec_review.container_runtime.catalog import load_catalog
from appsec_review.container_runtime.executor import ContainerExecutor
from appsec_review.lean.compare.judge import OTHER_PATH, UNOBSERVED, Run, same_path
from appsec_review.lean.compare.run import Comparer, Comparison
from appsec_review.lean.contracts import LEAN_IMAGE_TAG_DEFAULT
from appsec_review.lean.extract.capture import CompileUnit, capture
from appsec_review.lean.extract.library import LeanBuild, Library
from appsec_review.lean.extract.translate import Project
from appsec_review.lean.runner import LeanContainerRunner

ROOT = Path(__file__).resolve().parents[3]
UNIT = "a.cpp"
SOURCE = """#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <cstring>
#include <new>
#include <stdexcept>
#include <string>
extern "C" char *by_malloc(unsigned char n) { return static_cast<char *>(malloc(n % 4)); }
extern "C" char *by_new(unsigned char n) { return static_cast<char *>(::operator new(n % 4)); }
extern "C" char *too_much(unsigned char n) { return static_cast<char *>(::operator new((1ul << 40) + n)); }
extern "C" char first_of_new(unsigned char n) {
  char *p = static_cast<char *>(::operator new(n % 4));
  *p = 1;
  return *p;
}
static const unsigned long HUGE = 1ul << 37;
extern "C" int far_read(const char *p, unsigned char n) { return memcmp(p, p, HUGE + n) == 0; }
extern "C" void far_write(char *p, unsigned char n) { memset(p, 0, HUGE + n); }
struct Box {
  __attribute__((__always_inline__)) static unsigned long next(unsigned long x) { return x + 1; }
};
unsigned long after_next(unsigned long x) { return Box::next(x) + 1; }
extern "C" int order(const char *p, const char *q, unsigned char n) { return memcmp(p, q, n % 4); }
extern "C" int order_text(const char *p, const char *q) { return strcmp(p, q); }
extern "C" int digit(unsigned char c) { return isdigit(c); }
extern "C" int order_string(const char *p, const char *q) {
  std::string s(p);
  return s.compare(q);
}
extern "C" unsigned long length(const std::string &s) { return s.size(); }
unsigned long smaller(unsigned long a, unsigned long b) { return std::min(a, b); }
extern "C" bool freed_block(unsigned char n) {
  char *p = static_cast<char *>(malloc(16 + n % 4));
  free(p);
  char *q = static_cast<char *>(malloc(16 + n % 4));
  bool same = p == q;
  free(q);
  return same;
}
extern "C" bool block_end(unsigned char n) {
  char *p = static_cast<char *>(malloc(16)), *q = static_cast<char *>(malloc(16 + n % 4));
  bool same = p + 16 == q || q + 16 + n % 4 == p;
  free(p);
  free(q);
  return same;
}
extern "C" bool array_end(unsigned char n) {
  char a[16], b[16];
  a[n % 16] = b[n % 16] = 0;
  char *p = a, *q = b;
  return p + 16 == q || q + 16 == p;
}
extern "C" bool two_texts(unsigned char n) {
  const char *p = n % 2 ? "same end" : "other", *q = "end";
  return p + 5 == q;
}
static const int FIRST[] = {1, 2}, SECOND[] = {1, 2};
extern "C" bool two_tables(unsigned char n) {
  const int *p = FIRST, *q = SECOND;
  return p + n % 2 == q + n % 2;
}
extern "C" int is_known(int x) { return __builtin_constant_p(x) ? 1 : 2; }
extern "C" int traps(unsigned char n) {
  if (n % 2) __builtin_trap();
  return n;
}
extern "C" void refuse(const char *message) { std::__throw_length_error(message); }
struct Low { int code; };
struct High : Low { int more; };
struct Loud : std::runtime_error { using std::runtime_error::runtime_error; };
struct Owner {
  int *held;
  explicit Owner(int v) : held(new int(v)) {}
  Owner(const Owner &) = delete;
  ~Owner() { delete held; }
};
static void fail(unsigned char n) {
  switch (n % 8) {
    case 0: throw Low{4};
    case 1: throw High{{5}, 6};
    case 2: throw std::runtime_error("text");
    case 3: throw 7;
    case 4: throw Owner(n);
    case 5: std::__throw_out_of_range("far");
    case 6: throw Loud("");
  }
}
extern "C" int by_type(unsigned char n) {
  try {
    fail(n);
  } catch (const High &e) {
    return e.code + e.more;
  } catch (const Low &e) {
    return e.code;
  } catch (const std::logic_error &) {
    return 1;
  } catch (const std::exception &) {
    return 2;
  } catch (const Owner &e) {
    return *e.held;
  }
  return 0;
}
extern "C" int again(unsigned char n) {
  try {
    try {
      fail(n);
    } catch (const Low &) {
      throw;
    } catch (const std::exception &) {
      throw Low{n};
    } catch (...) {
      throw;
    }
  } catch (const High &e) {
    return e.more;
  } catch (const Low &e) {
    return e.code;
  }
  return 0;
}
extern "C" int inside(unsigned char n) {
  try {
    fail(n);
  } catch (...) {
    try {
      fail(n / 8);
    } catch (const Owner &e) {
      return *e.held;
    } catch (const std::runtime_error &) {
      return 3;
    }
    return 1;
  }
  return 0;
}
static int chosen(unsigned n) {
  if (n % 4 == 0) throw Low{4};
  return static_cast<int>(n);
}
extern "C" int first_use(unsigned char n) {
  for (unsigned i = 0; i < 2; i++) {
    try {
      static int value = chosen(n + i);
      return value;
    } catch (const Low &) {
    }
  }
  return 0;
}
struct Answer { bool ok; int n; };
extern "C" Answer answer(bool ok, int n) { return {ok, n}; }
extern "C" Answer half_answer(bool ok, signed char n) {
  Answer a;
  a.ok = ok;
  if (n > 0) a.n = n;
  return a;
}
extern "C" int use_half(bool ok, signed char n) { return half_answer(ok, n).n; }
extern "C" Answer relay(Answer a) { return a; }
extern "C" int take_answer(Answer a) { return a.ok ? a.n : 0; }
extern "C" int leading(unsigned x) { return __builtin_clz(x); }
extern "C" int trailing(unsigned long x) { return __builtin_ctzl(x % 8); }
extern "C" long distance(long x) { return labs(x); }
struct Digest { unsigned char data[16]; };
extern "C" Digest digest(unsigned char n) {
  Digest d;
  for (int i = 0; i < n % 17; i++) d.data[i] = n + i;
  return d;
}
struct Spot { const char *at; int n; };
extern "C" Spot spot(const char *p, int n) { return {p, n}; }
static Spot half_spot(const char *p, signed char n) {
  Spot s;
  s.at = p;
  if (n > 0) s.n = n;
  return s;
}
extern "C" const char *place(const char *p, signed char n) { return half_spot(p, n).at; }
struct Above {
  const int *limit;
  bool operator()(int x) const { return x > *limit; }
};
static bool ask(int, int, int, int, int, int x, Above above) { return above(x); }
extern "C" bool ask_last(const int *limit, int x) { return ask(1, 2, 3, 4, 5, x, Above{limit}); }
extern "C" const char *as_given(const char *p) { return p; }
extern "C" void nothing(const char *) {}
static unsigned next(unsigned *n) { return ++*n; }
extern "C" void step_on(unsigned *n) { next(n); }
"""
#: C passes the structure itself and leaves the copy to the call. C++ passes a temporary, which nobody else sees.
PLAIN = "c.c"
PLAIN_SOURCE = """struct Address { long kind; unsigned char bytes[24]; };
static long change(struct Address a) { a.kind ^= 1; return a.kind + a.bytes[3]; }
long unchanged(struct Address *a) { long n = change(*a); return n ^ a->kind; }
"""
#: Since C++20 the code of std::string is part of the unit, and a part of std::allocator is missing.
NEWER = "b.cpp"
NEWER_SOURCE = """#include <string>
#include <utility>
extern "C" void take_text(std::string &s, double d) { s = std::to_string(d); }
extern "C" void take(std::string &s, std::string &t) { s = std::move(t); }
extern "C" void take_itself(std::string &s) { std::string &t = s; s = std::move(t); }
extern "C" double step(double d) { return d > 0 ? 1.0 : 0.0; }
"""
MIN = "_ZSt3minImERKT_S2_S2_"
NEXT = "_ZN3Box4nextEm"
SIGNS = ("order", "order_text", "digit", "order_string")
#: Answers that C++ leaves open. A run of the model picks "no" for each.
OPEN = ("freed_block", "block_end", "array_end", "two_texts", "two_tables", "is_known")
#: ``first_use`` sets a static variable up again after an exception kept it from being set up.
CAUGHT = ("by_type", "again", "inside", "first_use")
#: Those that the memory build can answer with "yes", because it places blocks closer together and gives
#: freed storage out again. It then ran other code than the rest, and the case proves nothing.
PLACES = ("freed_block", "block_end", "array_end", "two_texts")
#: C++ forbids a null text here. The library throws instead, so no build can confirm the error.
NULL_TEXT = ("order_string", "refuse")
#: The one reason for which a case of these functions may prove nothing.
UNDECIDED = {**dict.fromkeys(PLACES, OTHER_PATH), **dict.fromkeys(NULL_TEXT, UNOBSERVED["libPrecondition"])}
#: Structures in a register, with three bytes that belong to no member.
HELD = ("answer", "half_answer", "use_half", "relay", "take_answer")
#: Bit counts, structures in two registers, and a pointer that is passed as an integer.
SMALL = ("leading", "trailing", "distance", "digest", "spot", "place", "ask_last")
NAMES = ("by_malloc", "by_new", "too_much", "first_of_new", "far_read", "far_write", *SIGNS, *OPEN, *CAUGHT, "traps",
         "refuse", MIN, NEXT, *HELD, *SMALL)
IDS = ("malloc", "new", "refused", "access", "read", "write", *SIGNS, *OPEN, *CAUGHT, "traps", "refuse",
       "min", "inline", *HELD, *SMALL)


@pytest.fixture(scope="module")
def comparer(tmp_path_factory: pytest.TempPathFactory) -> Comparer:
    docker = shutil.which("docker")
    if docker is None:
        pytest.skip("docker is not on this machine")
    for image in (LEAN_IMAGE_TAG_DEFAULT, "appsec-review/tool-native-cpp"):
        if not subprocess.run([docker, "image", "ls", "-q", image], capture_output=True, check=False).stdout:
            pytest.skip(f"the image {image} is not on this machine")
    if not (ROOT / "deploy/dagster/host-pins.toml").is_file():
        pytest.skip("this checkout has no deploy/dagster/host-pins.toml, which pins the images")
    folder = tmp_path_factory.mktemp("native")
    source = folder / "target"
    source.mkdir()
    (source / UNIT).write_text(SOURCE)
    (source / NEWER).write_text(NEWER_SOURCE)
    (source / PLAIN).write_text(PLAIN_SOURCE)
    executor = ContainerExecutor(load_catalog(ROOT), folder)
    units = [CompileUnit(UNIT, str(source), ("clang-18", "-c", str(source / UNIT))),
             CompileUnit(NEWER, str(source), ("clang-18", "-std=c++20", "-c", str(source / NEWER))),
             CompileUnit(PLAIN, str(source), ("clang-18", "-c", str(source / PLAIN)))]
    captured = capture(executor, source, units, folder / "ir")
    project = Project()
    for unit in (UNIT, NEWER, PLAIN):
        project.add_unit(unit, captured.units[unit].text())
    build = LeanBuild(LeanContainerRunner(repository_root=ROOT, run_root=folder), folder / "lean")
    return Comparer(Library(project), captured, executor, build, folder / "work")


@pytest.fixture(scope="module")
def results(comparer: Comparer) -> dict[str, Comparison]:
    found = comparer.compare(UNIT, [*NAMES, "length"], count=60, seed=1, controls=4)
    return {r.key[1]: r for r in found}


@pytest.fixture(scope="module")
def native(comparer: Comparer) -> dict[str, list[Run]]:
    """The native half on its own. It does not wait for Lean."""
    plans = [comparer.plan((UNIT, name), 60, 1, 1) for name in NAMES]
    kept = [p for p in plans if not isinstance(p, Comparison)]
    assert len(kept) == len(NAMES)
    lines = [c.line(f"{n}.{i}", n) for n, p in enumerate(kept) for i, c in enumerate(p.cases)]
    folder = comparer.work / "alone"
    folder.mkdir(parents=True)
    runs, _ = comparer.native(UNIT, kept, folder, lines, signs=True)
    return {name: [runs[f"{n}.{i}"] for i in range(60)] for n, name in enumerate(NAMES)}


@pytest.mark.parametrize("name", [n for n in NAMES if n not in PLACES], ids=[i for i in IDS if i not in PLACES])
def test_both_native_builds_answer_alike(native: dict[str, list[Run]], name: str) -> None:
    """A difference says that the second build ran other code, and makes the case prove nothing."""
    ended = [r for r in native[name] if r.status != "report" and r.memory and r.memory.status != "report"]
    assert [r for r in ended if r.memory and not same_path(r, r.memory)] == []


@pytest.mark.parametrize("name", NAMES, ids=IDS)
def test_both_sides_agree(results: dict[str, Comparison], name: str) -> None:
    r = results[name]
    assert (r.reason, r.mismatches, dict(r.failed)) == ("", [], {})
    assert set(r.inconclusive) <= {UNDECIDED.get(name)}
    assert r.agreed + sum(r.inconclusive.values()) == 60


def test_an_access_to_an_empty_block_is_caught(results: dict[str, Comparison]) -> None:
    assert results["first_of_new"].errors["oobWrite"] > 0


def test_a_range_of_many_gigabytes_is_reported_in_time(results: dict[str, Comparison]) -> None:
    assert results["far_read"].errors["oobRead"] > 0
    assert results["far_write"].errors["oobWrite"] > 0


def test_both_sides_stop_at_a_trap(results: dict[str, Comparison]) -> None:
    assert results["traps"].errors["trap"] > 0


def test_a_function_compiled_into_its_callers_only_is_compared(results: dict[str, Comparison]) -> None:
    assert results[NEXT].covered > 0


def test_a_library_template_is_compared_in_the_copy_of_the_target(results: dict[str, Comparison]) -> None:
    assert results[MIN].covered > 0


@pytest.mark.parametrize("name", SIGNS)
def test_a_result_that_cpp_leaves_open_is_the_one_the_model_picks(results: dict[str, Comparison], name: str) -> None:
    """Without that, 39 from memcmp and 1 from the model count as different."""
    r = results[name]
    assert r.agreed > sum(r.errors.values())


@pytest.mark.parametrize("name", CAUGHT)
def test_a_handler_takes_the_exceptions_of_its_type(results: dict[str, Comparison], name: str) -> None:
    """Both sides also agree on what is left on the heap, so a skipped destructor would show."""
    assert results[name].tested


def test_an_undefined_byte_in_the_message_of_an_exception_is_seen(results: dict[str, Comparison]) -> None:
    assert results["refuse"].errors["uninitRead"] > 0


def test_an_undefined_length_of_a_string_is_seen(results: dict[str, Comparison]) -> None:
    """The memory build cannot see it when std::string comes from the shared library."""
    r = results["length"]
    assert r.mismatches == [] and r.errors["uninitRead"] > 0


@pytest.mark.parametrize("name", HELD)
def test_a_structure_in_a_register_is_compared(results: dict[str, Comparison], name: str) -> None:
    r = results[name]
    assert r.tested and r.agreed > sum(r.errors.values())


@pytest.mark.parametrize("name", ["use_half", "take_answer"])
def test_a_member_without_a_value_is_reported_where_it_is_used(results: dict[str, Comparison], name: str) -> None:
    assert results[name].errors["uninitRead"] > 0


def test_returning_a_member_without_a_value_is_no_error_but_is_seen(comparer: Comparer) -> None:
    [r] = comparer.compare(UNIT, ["half_answer"], count=60, seed=1, controls=20)
    assert r.tested and r.errors["uninitRead"] == 0
    wrong = {"a member without a value gets one in a register", "an unused byte gets a value in a register"}
    assert wrong <= {c.name for c in r.controls if c.detected}


@pytest.mark.parametrize(
    ("name", "error"),
    [("leading", "libPrecondition"), ("trailing", "libPrecondition"), ("distance", "signedOverflow"), ("digest", "uninitRead"),
     ("place", "uninitRead")],
    ids=["leading", "trailing", "distance", "digest", "place"],
)
def test_an_input_without_a_result_is_an_error_on_both_sides(results: dict[str, Comparison], name: str, error: str) -> None:
    assert results[name].tested and results[name].errors[error] > 0


def test_the_copy_of_a_structure_is_the_callees_own(comparer: Comparer) -> None:
    [r] = comparer.compare(PLAIN, ["unchanged"], count=60, seed=1, controls=20)
    assert (r.reason, r.mismatches, dict(r.failed), r.tested) == ("", [], {}, True)
    assert "a structure passed by value is not copied" in {c.name for c in r.controls if c.detected}


def test_a_function_without_a_rule_to_replace_still_gets_wrong_models(comparer: Comparer) -> None:
    result, changed = "the result is another one", "an object changes as well"
    wanted = {"as_given": {result, changed}, "nothing": {changed}, "step_on": {"a call that returns something is left out"}}
    for r in comparer.compare(UNIT, [*wanted], count=60, seed=1, controls=4):
        assert (r.reason, r.mismatches, dict(r.failed), r.tested) == ("", [], {}, True)
        assert {c.name for c in r.controls if c.detected} == wanted[r.key[1]]


def test_strings_get_storage_and_move_as_in_a_cpp20_unit(comparer: Comparer) -> None:
    for r in comparer.compare(NEWER, ["take_text", "take", "take_itself", "step"], count=60, seed=1, controls=0):
        assert (r.key[1], r.reason, r.mismatches, dict(r.failed)) == (r.key[1], "", [], {})
        assert OTHER_PATH not in r.inconclusive
        assert r.agreed > sum(r.errors.values())
