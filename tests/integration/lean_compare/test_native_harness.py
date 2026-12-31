"""The comparison on small C++ functions, in the Lean and native containers.

Only the sanitizer builds can show these: the unit tests cannot compile the harness.
"""

from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path

import pytest

from appsec_review.lean.compare.inputs import Buffer, Case, read_case
from appsec_review.lean.compare.judge import ANOTHER_ERROR, LEFT_UNKNOWN, OTHER_PATH, UNOBSERVED, Run, same_path
from appsec_review.lean.compare.run import Comparer, Comparison
from appsec_review.lean.extract import leanprint
from tests.integration.lean_compare.containers import comparer_for

UNIT = "a.cpp"
SOURCE = """#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <cstring>
#include <map>
#include <new>
#include <stdexcept>
#include <string>
#include <string_view>
#include <unistd.h>
struct StopsAtStart { StopsAtStart() { __builtin_trap(); } };
StopsAtStart with_the_program, before_others __attribute__((init_priority(101)));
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
extern "C" int order_start(const char *p, const char *q, unsigned char n) { return strncmp(p, q, n % 8); }
extern "C" int letter(unsigned char c) { return isalnum(c); }
extern "C" int order_string(const char *p, const char *q) {
  std::string s(p);
  return s.compare(q);
}
extern "C" unsigned long length(const std::string &s) { return s.size(); }
extern "C" void append_one(std::string &s, const char *p) { s.append(p, 1); }
extern "C" unsigned long ends_with(const std::string &s) {
  std::string_view v = s;
  return v.size() * 256 + (v.empty() ? 0 : (unsigned char)v[v.size() - 1]);
}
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
static void outside(unsigned char n) {
  const std::string name(n / 4 % 32, 'x');
  if (n % 4 == 0) throw std::out_of_range("far");
  if (n % 4 == 1) throw std::out_of_range(name);
  if (n % 4 == 2) throw std::out_of_range("");
}
extern "C" void range_error(unsigned char n) { outside(n); }
extern "C" int range_caught(unsigned char n) {
  try {
    outside(n);
  } catch (const std::logic_error &) {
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
extern "C" int lower(signed char c) { return tolower(c > 0 && c < 32 ? c + 64 : c); }
extern "C" char *copy_text(char *to, const char *from) { return strcpy(to, from); }
extern "C" char *extend(char *to, const char *from, unsigned char n) { return strncat(to, from, n % 8); }
struct Digits { unsigned char at[14]; };
extern "C" int parsed(const Digits &d) {
  char text[15] = {};
  for (int i = 0; i < 14; i++) text[i] = "\\t +-0123456789"[d.at[i] % 14];
  return atoi(text);
}
std::map<int, int> whole_type() { return {}; }  // Without it the unit has no description of the type.
struct Moves { unsigned char node[24]; };
struct Shape { signed char links[9][4], up[8], down[8]; };
extern "C" void grow_tree(const Moves &moves, Shape &out) {
  using Node = std::_Rb_tree_node_base;
  Node nodes[9] = {}, &header = nodes[8];
  bool in[8] = {};
  header._M_left = header._M_right = &header;
  for (unsigned char move : moves.node) {
    const int k = move % 8;
    if (in[k]) {
      std::_Rb_tree_rebalance_for_erase(&nodes[k], header);
    } else {
      Node *p = &header;
      bool left = true;
      for (Node *at = header._M_parent; at; at = left ? at->_M_left : at->_M_right) {
        p = at;
        left = k < at - nodes;
      }
      std::_Rb_tree_insert_and_rebalance(left, &nodes[k], p, header);
    }
    in[k] = !in[k];
  }
  for (int i = 0; i < 9; i++) {
    const Node &n = nodes[i];
    out.links[i][0] = n._M_color;
    out.links[i][1] = n._M_parent ? n._M_parent - nodes : -1;
    out.links[i][2] = n._M_left ? n._M_left - nodes : -1;
    out.links[i][3] = n._M_right ? n._M_right - nodes : -1;
  }
  int count = 0;
  for (Node *at = header._M_left; at != &header; at = std::_Rb_tree_increment(at)) out.up[count++] = at - nodes;
  while (count < 8) out.up[count++] = -1;
  const Node *back = &header;
  for (count = 0; back != header._M_left; count++) out.down[count] = (back = std::_Rb_tree_decrement(back)) - nodes;
  while (count < 8) out.down[count++] = -1;
}
extern "C" int key_after(const std::map<int, int> &m, unsigned char n) {
  auto at = m.begin();
  for (int i = 0; i < n % 4; i++) ++at;
  return at == m.end() ? -1 : at->first;
}
extern "C" int key_before(std::map<int, int> &m, unsigned char n) {
  auto at = m.end();
  for (int i = 0; i < n % 4; i++) --at;
  return at == m.end() ? -1 : at->first;
}
extern "C" int value_at(const std::map<int, int> &m, int key) { return m.find(key)->second; }
extern "C" void set_first(std::map<int, int> &m, int to) { m.begin()->second = to; }
extern "C" int take_out(std::map<int, int> &m, int key) {
  auto at = key & 1 ? m.begin() : m.find(key);
  auto next = m.erase(at);
  return next == m.end() ? -1 : next->second;
}
extern "C" bool leads_on(const std::_Rb_tree_node_base *x) { return std::_Rb_tree_increment(x) != x; }
struct Counted { int n; };
struct Named { const char *name; int length() const { return name[0] ? 2 : 1; } };
struct Stepper : Counted, Named {
  int (Stepper::*step)() const;
  int up() const { return n + 1; }
};
extern "C" int step_once(const char *name, signed char n, bool up) {
  Stepper s;
  s.n = n;
  s.name = name;
  s.step = up ? &Stepper::up : &Stepper::length;
  return (s.*s.step)();
}
extern "C" void leave(unsigned char *p, unsigned char n) {
  p[0] = n;
  if (n % 4 == 0) _exit(n);
  if (n % 4 == 1) _Exit(n);
  if (n % 4 == 2) quick_exit(n);
  p[0] = 0;
}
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
SIGNS = ("order", "order_text", "order_start", "digit", "letter", "order_string")
#: Answers that C++ leaves open. A run of the model picks "no" for each.
OPEN = ("freed_block", "block_end", "array_end", "two_texts", "two_tables", "is_known")
#: ``first_use`` sets a static variable up again after an exception kept it from being set up.
CAUGHT = ("by_type", "again", "inside", "first_use", "range_error", "range_caught")
#: Those that the memory build can answer with "yes", because it places blocks closer together and gives
#: freed storage out again. It then ran other code than the rest, and the case proves nothing.
PLACES = ("freed_block", "block_end", "array_end", "two_texts")
#: C++ forbids a null text here. The library throws instead, so no build can confirm the error.
NULL_TEXT = ("order_string", "refuse")
#: The one reason for which a case of these functions may prove nothing.
UNDECIDED = {
    **dict.fromkeys(PLACES, OTHER_PATH),
    **dict.fromkeys((*NULL_TEXT, "lower", "parsed"), UNOBSERVED["libPrecondition"]),
    # A null text of one character. A string that needs new storage for it copies nothing.
    "append_one": UNOBSERVED["libPrecondition"],
    "extend": "the model does not describe this step: strncat from the text that it extends",
    # With the length of a string that nobody set, the build that checks addresses reads on and stops later.
    "ends_with": ANOTHER_ERROR,
    # An ``Owner`` that leaves the function. The harness of the model does not run its destructor.
    "again": LEFT_UNKNOWN,
}
#: Structures in a register, with three bytes that belong to no member.
HELD = ("answer", "half_answer", "use_half", "relay", "take_answer")
#: Bit counts, structures in two registers, and a pointer that is passed as an integer.
SMALL = ("leading", "trailing", "distance", "digest", "spot", "place", "ask_last")
#: A call through a pointer to a member function, once with an object that starts inside the given one.
MEMBERS = ("step_once",)
#: Functions for characters and texts.
TEXTS = ("lower", "copy_text", "extend", "parsed", "ends_with")
#: The functions of the shared library that walk and change the tree under std::map.
TREE = ("grow_tree", "key_after", "key_before", "leads_on")
#: Those that can reach the end of a map where only an element is allowed.
TREE_ENDS = ("key_after", "key_before", "value_at", "set_first", "take_out")
#: The three functions that end the program without running its handlers.
ENDS = ("leave",)
NAMES = ("by_malloc", "by_new", "too_much", "first_of_new", "far_read", "far_write", *SIGNS, *OPEN, "traps", "refuse", MIN, NEXT,
         "append_one", *HELD, *SMALL, *TEXTS, *TREE, *TREE_ENDS[2:], *MEMBERS, *CAUGHT, *ENDS)
IDS = ("malloc", "new", "refused", "access", "read", "write", *SIGNS, *OPEN, "traps", "refuse", "min", "inline", "append",
       *HELD, *SMALL, *TEXTS, *TREE, *TREE_ENDS[2:], *MEMBERS, *CAUGHT, *ENDS)


@pytest.fixture(scope="module")
def comparer(tmp_path_factory: pytest.TempPathFactory) -> Comparer:
    files = {UNIT: SOURCE, NEWER: NEWER_SOURCE, PLAIN: PLAIN_SOURCE}
    return comparer_for(tmp_path_factory.mktemp("native"), files, {NEWER: "-std=c++20"})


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


def test_a_number_is_not_taken_for_the_address_of_a_variable(comparer: Comparer) -> None:
    """Variables of 64 KB and more anywhere in the first 48 MB would be found, such as those of the harness itself."""
    plan = comparer.plan((UNIT, "copy_text"), 1, 1, 0)
    assert not isinstance(plan, Comparison)
    numbers = b"".join(n.to_bytes(8, "little") for n in range(0x10000, 0x3000000, 0x10000))
    case = Case([Buffer("m", 8, list(bytes(8) + numbers)), Buffer("m", 8, list(b"a\0"))], [("p", 0, 0), ("p", 1, 0)])
    folder = comparer.work / "numbers"
    folder.mkdir(parents=True)
    run = comparer.native(UNIT, [replace(plan, cases=[case])], folder, [case.line("0.0", 0)])[0]["0.0"]
    assert (run.status, sorted(run.regions)) == ("ok", ["0", "1"])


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


def test_again_is_undecided_only_for_an_owner(results: dict[str, Comparison]) -> None:
    """Every input for which ``fail`` throws an ``Owner``, and no other."""
    rows = [json.loads(line) for line in results["again"].transcript.splitlines()]
    found = [(read_case(row["case"]).args[0][1], row["result"]) for row in rows if "case" in row]
    owners = [n for n, _ in found if int(n) % 8 == 4]
    assert owners and len(found) == 60
    assert [n for n, result in found if result == "inconclusive"] == owners


def test_the_one_character_that_std_string_copies_past_the_end_is_seen(native: dict[str, list[Run]]) -> None:
    """The library copies one character without memcpy, and its precompiled code has no checks."""
    found = [r.report for r in native["append_one"] if r.status == "report"]
    assert [r for r in found if r["access"] == "read" and any("_S_copy" in f[0] for f in r["frames"])]


def test_the_model_reports_one_copied_character_that_is_missing_or_unset(results: dict[str, Comparison]) -> None:
    errors = results["append_one"].errors
    assert errors["oobRead"] > 0 and errors["uninitRead"] > 0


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


def test_a_character_without_a_value_ends_a_copy(comparer: Comparer) -> None:
    for r in comparer.compare(UNIT, ["copy_text", "extend"], count=300, seed=1, controls=0):
        assert r.mismatches == [] and r.errors["uninitRead"] > 0


def test_a_wrong_text_function_is_caught(comparer: Comparer) -> None:
    names = ["order_start", "letter", "lower", "extend", "parsed"]
    caught = [{c.name for c in r.controls if c.detected} for r in comparer.compare(UNIT, names, count=60, seed=1, controls=40)]
    wrong = ["a comparison of texts ignores its limit", "a digit is not alphanumeric", "a capital letter stays one",
             "one character too many is added to a text", "a number in a text loses its sign"]
    assert [w for w, c in zip(wrong, caught, strict=True) if w not in c] == []


def test_the_memory_of_a_program_that_ends_at_once_is_compared(comparer: Comparer) -> None:
    """Without the memory, a wrong value written before the end would go unnoticed."""
    [r] = comparer.compare(UNIT, ["leave"], count=60, seed=1, controls=20)
    assert (r.reason, r.mismatches, dict(r.failed), dict(r.inconclusive), r.tested) == ("", [], {}, {}, True)
    assert r.errors[""] > 0 and r.lines_missed == []
    assert {"a stored value is off by one", "a store is dropped"} <= {c.name for c in r.controls if c.detected}


def test_a_wrong_step_in_a_tree_is_caught(comparer: Comparer) -> None:
    r, after, before, loose = comparer.compare(UNIT, list(TREE), count=60, seed=1, controls=40)
    assert r.tested and after.tested and before.tested
    caught = {c.name for x in (r, after, before) for c in x.controls if c.detected}
    assert {
        "the next node of a tree is at most one step up",
        "the previous node of a tree is at most one step up",
        "a new node leaves the root of its tree red",
        "a removed node leaves its tree with a wrong last node",
    } <= caught
    assert loose.mismatches == [] and loose.errors


@pytest.mark.parametrize("name", TREE_ENDS)
def test_the_end_of_a_map_used_as_an_element_is_an_error_on_both_sides(results: dict[str, Comparison], name: str) -> None:
    """Without the check, most of these read or write the map itself and go on."""
    assert results[name].tested and results[name].errors["noElement"] > 0 and results[name].values > 0


def test_a_model_that_takes_the_end_of_a_map_for_an_element_is_caught(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The checks stand in the models of library functions that the code calls, where no wrong model replaces them."""
    for rule in ("checkElement", "checkPrevious"):
        monkeypatch.setitem(leanprint.OPS, f"StdTree.{rule}", "(fun (_ : Ptr) (_ : Site) => (pure () : M Unit))")
    found = comparer_for(tmp_path, {UNIT: SOURCE}).compare(UNIT, TREE_ENDS, count=60, seed=1, controls=0)
    assert [r.key[1] for r in found if not any("no element at this end" in why for _, why in r.mismatches)] == []


def test_a_pointer_to_a_member_function_names_the_function_and_moves_the_object(comparer: Comparer) -> None:
    [r] = comparer.compare(UNIT, ["step_once"], count=60, seed=1, controls=20)
    assert (r.reason, r.mismatches, dict(r.failed), r.tested) == ("", [], {}, True)
    wrong = {"a pointer leads to another function", "a byte address is one off", "a call through a pointer is left out"}
    assert wrong <= {c.name for c in r.controls if c.detected}


def test_strings_get_storage_and_move_as_in_a_cpp20_unit(comparer: Comparer) -> None:
    for r in comparer.compare(NEWER, ["take_text", "take", "take_itself", "step"], count=60, seed=1, controls=0):
        assert (r.key[1], r.reason, r.mismatches, dict(r.failed)) == (r.key[1], "", [], {})
        assert OTHER_PATH not in r.inconclusive
        assert r.agreed > sum(r.errors.values())
