"""Outside functions that hand over new objects through a pointer, compared with answers that the model chose.

A wrong model that only such an answer can show has to be noticed.
"""

from __future__ import annotations

import json
from collections.abc import Callable

import pytest

from appsec_review.lean.compare import run
from appsec_review.lean.compare.controls import CONTROLS, printer_for
from appsec_review.lean.compare.run import Comparer, Comparison
from appsec_review.lean.determination.frame import Code
from appsec_review.lean.determination.model import ModelVariable
from appsec_review.lean.determination.outside import Outside, Signature
from tests.integration.lean_compare.containers import ROOT, comparer_for

UNIT = "a.cpp"
SOURCE = """#include <cstdlib>
#include <netdb.h>
extern "C" {
int make(int **to);
int opened(int x) {
  int *p = nullptr;
  if (make(&p) != 0) return x;
  int v = *p;
  free(p);
  return v > 5 ? 1 : 2;
}

struct Socket { int type, v4, v6; char rest[205844]; };
struct Address { unsigned type; unsigned char ip[16]; unsigned short port; };
int take(Socket *from, Socket **fresh, Address *peer);
int accepted(Socket *from) {
  Socket *fresh;
  Address peer;
  if (take(from, &fresh, &peer) < 0) return fresh ? -2 : -1;
  fresh->type = peer.type;
  int r = fresh->type > 1 ? peer.port : 0;
  free(fresh);
  return r;
}

struct Node { int v, w; Node *next; };
int find(Node **to);
void drop(Node *all);
int counted(int want) {
  Node *all = nullptr;
  if (find(&all) != 0) return -1;
  int n = 0;
  for (Node *x = all; x; x = x->next) n += x->v > want;
  drop(all);
  return n;
}

int handed(int x) {
  Node *a = static_cast<Node *>(malloc(sizeof(Node))), *b = static_cast<Node *>(malloc(sizeof(Node)));
  if (!a || !b) {
    free(a);
    free(b);
    return 0;
  }
  *b = {x, x, nullptr};
  *a = {x, x, b};
  drop(a);
  return x > 3 ? 1 : 2;
}

int pay(int x);
int grown(int x) {
  int *p = static_cast<int *>(malloc(4));
  if (!p) return 0;
  *p = x;
  int *q = static_cast<int *>(realloc(p, 8));
  if (!q) {
    free(p);
    return 0;
  }
  int r = pay(q[0]) > 3 ? q[0] : 1;
  free(q);
  return r;
}

int resolved(const char *host) {
  addrinfo hints{};
  addrinfo *all = nullptr;
  if (getaddrinfo(host, nullptr, &hints, &all) != 0) return -1;
  int n = 0;
  for (addrinfo *x = all; x; x = x->ai_next) n += x->ai_family == AF_INET ? 1 : 100;
  freeaddrinfo(all);
  return n;
}

void stopped(int x) {
  int *p = static_cast<int *>(malloc(4));
  if (!p) return;
  *p = pay(x);
  free(p);
  abort();
}

int *latest;
void refresh();
int current() {
  refresh();
  return latest ? *latest : -1;
}
}
"""
#: As in the description of the function of DDNet that accepts a connection, without what it requires.
TAKE = (
    "returns; changes arg2, 8; changes arg3, 24; creates; ensures -1 ≤ result.toInt ∧ "
    "(result.toInt = -1 → ptr(arg2) = null) ∧ (0 ≤ result.toInt → created(ptr(arg2)) ∧ from_malloc(ptr(arg2)) "
    "∧ writable(ptr(arg2), 205856) ∧ plain(arg3, 20 + 2) ∧ (u32(arg3) = 1 ∨ u32(arg3) = 2))"
)
FIND = (
    "returns; changes arg1, 8; creates; ensures result.toInt = 0 → linked(x, ptr(arg1), ptr(x + 8), "
    "created(x) ∧ from_malloc(x) ∧ writable(x, 16) ∧ plain(x, 8))"
)
MAKE = (
    "returns; requires writable(arg1, 8); changes arg1, 8; creates; ensures result.toInt = 0 → "
    "created(ptr(arg1)) ∧ from_malloc(ptr(arg1)) ∧ plain(ptr(arg1), 4)"
)
MADE_UP = {
    "make": ("i32 (ptr)", MAKE),
    "take": ("i32 (ptr, ptr, ptr)", TAKE),
    "find": ("i32 (ptr)", FIND),
    "pay": ("i32 (i32)", "returns"),
    "drop": ("void (ptr)", "returns; requires arg1 ≠ null; releases linked(x, arg1, ptr(x + 8))"),
}
REAL = {"getaddrinfo": "i32 (ptr, ptr, ptr, ptr)", "freeaddrinfo": "void (ptr)"}
LATEST = ModelVariable("latest", "latest", "int *", 8, False)
FREE, LOST = "storage is not freed", "what outside code writes is lost"
#: By function: the function that it calls, a wrong model of it that only a new object can show, and the number of
#: inputs. The objects of ``take`` are large, so each input with one takes long, and every second one can show it.
WRONG = {
    "opened": ("make", "a signed comparison allows equality", 300),
    "accepted": ("take", "a signed comparison allows equality", 60),
    "counted": ("find", "a signed comparison allows equality", 300),
}


def descriptions() -> list[Outside]:
    library = json.loads((ROOT / "data/lean/libraries/glibc-2.39.json").read_text())
    texts = {row["symbol"]: entry["lean_expr"] for entry in library["functions"] for row in entry["symbols"]}
    rows = [Outside.read(name, Signature.of(name, kind), (), text) for name, (kind, text) in MADE_UP.items()]
    rows += [Outside.read(name, Signature.of(name, kind), (), texts[name]).with_errno() for name, kind in REAL.items()]
    kind = Signature.of("refresh", "void ()")
    return [*rows, Outside.read("refresh", kind, (), "returns; changes variables", [LATEST], Code())]


@pytest.fixture(scope="module")
def comparer(tmp_path_factory: pytest.TempPathFactory) -> Comparer:
    return comparer_for(tmp_path_factory.mktemp("objects"), {UNIT: SOURCE}, outside=descriptions())


def with_wrong(name: str) -> Callable[..., list]:
    control = next(c for c in CONTROLS if c.name == name)
    return lambda *_: [(name, printer_for(control, 0))]


@pytest.mark.parametrize("name", WRONG)
def test_a_wrong_use_of_a_new_object_is_noticed(comparer: Comparer, name: str) -> None:
    called, wrong, count = WRONG[name]
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(run, "choose", with_wrong(wrong))
        (r,) = comparer.compare(UNIT, [name], count=count, seed=1)
    assert (r.reason, r.mismatches, dict(r.failed)) == ("", [], {})
    assert r.agreed > sum(r.inconclusive.values())
    assert r.untried.get(called, ()) == () and r.covered == r.regions
    assert [(c.name, c.detected) for c in r.wrong_models] == [(wrong, True)]


def test_a_right_model_that_frees_a_new_object_is_tested(comparer: Comparer) -> None:
    (r,) = comparer.compare(UNIT, ["opened"], count=300, seed=1)
    assert (r.reason, r.mismatches, dict(r.failed)) == ("", [], {})
    assert FREE in [c.name for c in r.wrong_models if c.detected]
    assert r.tested and FREE not in r.unjudged


def test_a_lost_free_before_the_program_ends_is_not_judged(comparer: Comparer) -> None:
    """Natively nothing shows what a program that ended itself had freed."""
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(run, "choose", with_wrong(FREE))
        (r,) = comparer.compare(UNIT, ["stopped"], count=40, seed=1)
    assert (r.reason, r.mismatches, dict(r.failed)) == ("", [], {})
    assert r.agreed > sum(r.inconclusive.values())
    assert (r.unjudged, r.unexercised, r.wrong_models) == ([FREE], [], [])


@pytest.mark.parametrize("name", ["resolved", "current"])
def test_both_sides_agree(comparer: Comparer, name: str) -> None:
    (r,) = comparer.compare(UNIT, [name], count=300, seed=1)
    assert isinstance(r, Comparison)
    assert (r.reason, r.mismatches, dict(r.failed)) == ("", [], {})
    assert r.agreed > sum(r.inconclusive.values())
    assert not any(r.untried.values()) and r.covered == r.regions


@pytest.mark.parametrize(
    ("name", "wrong"),
    [("opened", FREE), ("counted", LOST), ("handed", LOST), ("grown", FREE)],
    ids=["given-and-freed", "given-and-released", "own-and-released", "own-and-freed"],
)
def test_storage_that_stays_behind_is_noticed(comparer: Comparer, name: str, wrong: str) -> None:
    """Nothing leads to such a block any more, so only a count of the live ones can show it."""
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(run, "choose", with_wrong(wrong))
        (r,) = comparer.compare(UNIT, [name], count=200, seed=1)
    assert (r.reason, r.mismatches, dict(r.failed)) == ("", [], {})
    assert r.agreed > sum(r.inconclusive.values())
    assert [(c.name, c.detected) for c in r.wrong_models] == [(wrong, True)]
