"""What code outside a model finds and changes, where the two sides keep it in different places or can't name it.

Arguments that are passed by value, exception objects, pointers to memory of a library, and memory that a call
changes through a pointer that an earlier one kept. Also the ways in which a program ends itself.
"""

from __future__ import annotations

import pytest

from appsec_review.lean.compare.run import Comparer, Comparison
from appsec_review.lean.determination.outside import Outside, Signature
from tests.integration.lean_compare.containers import comparer_for

UNIT = "a.cpp"
SOURCE = """#include <cstdlib>
#include <exception>
#include <stdexcept>
#include <unistd.h>
struct Big {
  long a[3];
};
struct Err {
  int code;
};
struct Handle {
  int *inner;
  int n;
  long more[8];  // The compiler copies it as a block.
};
extern "C" {
static int *g_kept;
static int g_hidden = 7;
int look_big(const Big *b) { return int(b->a[0] ^ b->a[1]) & 1; }
int look(const int *p) { return *p + 1; }
int look_error(const std::runtime_error *e) { return e != nullptr; }
void keep(int *p) { g_kept = p; }
void bump() { ++*g_kept; }
int rest() { return 1; }
void mark(char *p) { p[1] = 1; }
void open_handle(Handle *h) {
  h->inner = &g_hidden;
  h->n = 3;
}
int read_handle(const Handle *h) { return *h->inner + h->n; }
void close_handle(Handle *h) {
  ++*h->inner;
  h->inner = nullptr;
}

int use_big(Big b, int *out) {
  b.a[1] = 1;
  *out = 2;
  return look_big(&b);
}
int use_caught(short v) {
  try {
    if (v > 0) throw Err{v};
  } catch (const Err &e) {
    return look(&e.code);
  }
  return 0;
}
int use_error(short v) {
  try {
    if (v > 0) throw std::runtime_error("no");
  } catch (const std::runtime_error &e) {
    return look_error(&e);
  }
  return 0;
}
int use_kept(short v) {
  int a = v;
  keep(&a);
  bump();
  return a;
}
int use_unchanged(short v) {
  int a = v;
  keep(&a);
  return a + rest();
}
static int once(int v) {
  int a = v;
  keep(&a);
  return a;
}
int use_finished(short v) { return once(v) + once(v + 1) + rest(); }
static int large(short v) {
  char room[70000];
  room[0] = char(v);
  mark(room);
  return room[0] + room[1];
}
int use_large(short v) { return large(v) + rest(); }
int use_handle(Handle *out) {
  Handle h;
  open_handle(&h);
  *out = h;
  int got = read_handle(&h);
  close_handle(&h);
  return got > 0 ? h.n : 0;
}
int use_end(unsigned char v) {
  switch (v % 6) {
    case 1: abort();
    case 2: _exit(1);
    case 3: std::terminate();
    case 4: exit(2);
    default: return rest();
  }
}
}
"""
#: The types of the functions that have no model.
OUTSIDE = {
    "look_big": "i32 (ptr)",
    "look": "i32 (ptr)",
    "look_error": "i32 (ptr)",
    "keep": "void (ptr)",
    "bump": "void ()",
    "rest": "i32 ()",
    "mark": "void (ptr)",
    "open_handle": "void (ptr)",
    "read_handle": "i32 (ptr)",
    "close_handle": "void (ptr)",
}
NAMES = (
    *("use_big", "use_caught", "use_error", "use_unchanged", "use_finished", "use_large", "use_handle"),
    "use_end",
)


@pytest.fixture(scope="module")
def comparer(tmp_path_factory: pytest.TempPathFactory) -> Comparer:
    outside = [Outside.read(name, Signature.of(name, kind), (), "returns").with_errno() for name, kind in OUTSIDE.items()]
    return comparer_for(tmp_path_factory.mktemp("memory"), {UNIT: SOURCE}, outside=outside)


@pytest.fixture(scope="module")
def results(comparer: Comparer) -> dict[str, Comparison]:
    found = comparer.compare(UNIT, [*NAMES, "use_kept"], count=40, seed=1, controls=8)
    return {r.key[1]: r for r in found}


@pytest.mark.parametrize("name", NAMES)
def test_both_sides_agree(results: dict[str, Comparison], name: str) -> None:
    r = results[name]
    assert (r.reason, r.mismatches, dict(r.failed)) == ("", [], {})
    assert r.agreed >= 35, r.inconclusive
    assert sum(r.recorded.values()) > 0


def test_a_program_that_ends_itself_is_an_agreed_error(results: dict[str, Comparison]) -> None:
    assert results["use_end"].errors[""] > 10


def test_a_change_through_a_pointer_that_an_earlier_call_kept_has_no_answer(results: dict[str, Comparison]) -> None:
    r = results["use_kept"]
    assert (r.reason, r.mismatches, r.agreed) == ("", [], 0)
    assert all("it changed memory through a pointer that it had kept" in why for why in r.inconclusive)
