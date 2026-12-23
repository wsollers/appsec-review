"""Which functions clearly cannot get an object of the program, as far as made-up source shows."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import replace

import pytest

from appsec_review.jobs.job_lean_statement_check.signatures import Signatures
from tests.unit.job_lean_statement_check.scene import functions_in
from tests.unit.lean_determination.examples import PATH, Target

DECLARED = """\
struct Queue { int count; };
enum Mode { kIdle, kBusy };
using Size = unsigned long;
static int g_total;
static const int kLimit = 4;
#define WIDTH 8
#define FIRST first_queue()
Queue *first_queue() { return nullptr; }
int twice(int n) { return 2 * n; }
"""


def signatures(text: str, calls: Mapping[str, tuple[str, ...]], *, indirect: bool = False,
               readable: bool = True) -> Signatures:
    text = DECLARED + text
    rows = functions_in(text, {"first_queue": (), "twice": (), **calls})
    target = Target(functions=tuple(replace(row, has_indirect_calls=indirect) for row in rows))
    return Signatures(target.graph, {PATH: text.splitlines()} if readable else {}, {})


@pytest.mark.parametrize("text", [
    "int check(int n, const char *text) { return n + text[0]; }",
    "bool check(Mode mode, Size size) { return mode == kIdle && size < kLimit; }",
    "int check(const uint8_t *data, size_t size) {\n    return size < WIDTH ? 0 : twice(data[0]); // not a Queue\n}",
    "int check() { return Queued(\"g_total\"); }",
], ids=["values", "own-plain-types", "calls-and-comments", "strings"])
def test_a_function_that_handles_only_plain_values_is_clear(text: str) -> None:
    assert signatures(text, {"check": ("twice",)}).clear("check")


@pytest.mark.parametrize("text, callees", [
    ("int check(const Queue &queue) { return 1; }", ()),
    ("int check(void *any) { return 1; }", ()),
    ("int check(char *text) { return text[0]; }", ()),
    ("int check(int *count) { return *count = 9; }", ()),
    ("Queue check() { return {}; }", ()),
    ("template <typename T> int check(T value) { return 1; }", ()),
    ("int check(void (*done)(int)) { return 1; }", ()),
    ("int check(queue) Queue *queue; { return 1; }", ()),
    ("int check(Unknown thing) { return 1; }", ()),
    ("int check(int n) { return g_total += n; }", ()),
    ("int check(int n) { return FIRST->count = n; }", ()),
    ("int check(int n) { extern int hidden; return hidden = n; }", ()),
    ("int check(int n) { return first_queue()->count = n; }", ("first_queue",)),
], ids=["class", "any-pointer", "text", "member-pointer", "result", "template", "callback", "old-head", "unknown-type",
        "variable", "macro", "extern", "gets-it-from-a-call"])
def test_a_function_that_may_get_an_object_or_change_one_is_not_clear(text: str, callees: tuple[str, ...]) -> None:
    assert not signatures(text, {"check": callees}).clear("check")


def test_a_function_is_not_clear_when_its_calls_or_its_source_are_unknown() -> None:
    text = "int check(int n) { return n; }"
    assert signatures(text, {"check": ()}).clear("check")
    assert not signatures(text, {"check": ()}, indirect=True).clear("check")
    assert not signatures(text, {"check": ()}, readable=False).clear("check")


def test_members_are_never_clear() -> None:
    text = "namespace net {\nint Pool::size(int n) { return n; }\nint helper(int n) { return n; }\n}\n"
    found = signatures(text, {"net::Pool::size": (), "net::helper": ()})
    assert (found.clear("size"), found.clear("helper")) == (False, True)


def test_what_leads_to_a_class_is_followed_through_other_classes_and_variables() -> None:
    found = signatures("""\
struct Server { Queue waiting; };
static Server g_server;
int push(Queue &queue) { return ++queue.count; }
int run(Server &server) { return push(server.waiting); }
int start() { return run(g_server); }
int again() { return start(); }
""", {"push": (), "run": ("push",), "start": ("run",), "again": ("start",)})
    names = found.leading_to(found.classes_of(["push"]))
    assert names == {"Queue", "Server", "g_server"}
    assert set(found.having(names)) == {"first_queue", "push", "run", "start"}
