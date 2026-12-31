"""Which function a cited line belongs to, and which ones a range of lines touches."""
from __future__ import annotations

from collections import Counter

import pytest

from appsec_review.review.cited_code import MAX_FUNCTIONS, Cited, CitedCode, FileFunctions
from appsec_review.review.line_owners import CUT, LAMBDA, Node, ParsedFile
from appsec_review.review.slicing import spans

FUNCTION = "function_definition"
#: ``serve`` with a lambda on lines 4 to 6 and a member of a local class on line 7, a comment, and ``stop``.
SERVER = """\
void serve(Queue &queue)
{
	int count = 0;
	auto send = [&](int size) {
		queue.push(size);
	};
	struct Local { void clear() { wipe(); } };
	send(count);
}

// Ends the server.
static void
stop()
{
	exit(0);
}
""".split("\n")


def node(kind: str, first: int, last: int, start: int = 0, end: int = 90) -> Node:
    return Node(kind, first, last, first * 100 + start, last * 100 + end)


NODES = {node(FUNCTION, 1, 9), node(LAMBDA, 4, 6, 13), node(FUNCTION, 7, 7, 20, 60), node(FUNCTION, 12, 16)}


def functions(lines=SERVER, nodes=NODES, *, path: str = "server.cpp", **options) -> FileFunctions:
    return FileFunctions(path, lines, ParsedFile(set(nodes), **options) if nodes is not None else None)


def shown(found: Cited) -> list[tuple[int, str]]:
    return [(part.line, part.name) for part in found.parts]


def test_a_lambda_and_a_member_of_a_local_class_are_functions_of_their_own() -> None:
    server = functions()
    around, inside, first, member = (server.cited(line).parts[0] for line in (3, 5, 4, 7))
    assert [part.function for part in (around, inside, member)] == [(1, 9), (4, 6), (7, 7)]
    assert first.function not in (around.function, inside.function)         # the line may be either's
    assert server.cited(8).parts[0].function == around.function
    assert [part.name for part in (around, inside, first)] == ["serve", "", "serve"]


def test_a_range_counts_every_function_that_it_touches_once() -> None:
    server = functions()
    assert shown(server.cited(8, 15)) == [(8, "serve"), (11, ""), (13, "stop")]         # line 13 has the name, line 12 doesn't
    assert shown(server.cited(8, 12)) == [(8, "serve"), (11, ""), (12, "stop")]
    assert [part.function for part in server.cited(1, 9).parts] == [(1, 9), (4, 6), (7, 7)]
    assert server.cited(8, 10) == Cited((CitedCode(8, (1, 9), "serve"),))               # an empty line is nothing
    assert server.cited(3, 3) == server.cited(3) == server.cited(3, 2) == Cited((CitedCode(3, (1, 9), "serve"),))


@pytest.mark.parametrize("nodes", [None, "parsed"])
def test_a_range_over_too_many_functions_is_not_followed(nodes) -> None:
    lines = [line for number in range(MAX_FUNCTIONS + 1) for line in (f"int f{number}()", "{", "}")]
    many = functions(lines, nodes and {node(FUNCTION, first, first + 2) for first in range(1, len(lines), 3)})
    enough = many.cited(1, 3 * MAX_FUNCTIONS)
    assert (len(enough.parts), enough.whole) == (MAX_FUNCTIONS, True)
    assert many.cited(1, len(lines)) == Cited((CitedCode(1, (1, 3), "f0"),), whole=False)
    assert many.cited(2, 10**9).whole is False


@pytest.mark.parametrize(("kind", "options"), [("ERROR", {}), ("preproc_function_def", {}), (None, {"cut": True})])
def test_a_line_whose_parse_is_in_doubt_is_not_taken_for_the_function_around_it(kind, options) -> None:
    server = functions(nodes={node(FUNCTION, 1, 9), *([node(kind, 3, 4, 5)] if kind else [])}, **options)
    assert server.cited(3).parts[0].function != server.cited(8).parts[0].function
    assert server.cited(3).parts[0].line == 3


def test_without_a_parse_the_text_decides_as_for_the_other_questions() -> None:
    server = functions(nodes=None)
    for line in range(1, len(SERVER)):
        found = spans.resolve(tuple(SERVER), line, "server.cpp", "", max_lines=len(SERVER)).extent
        assert server.cited(line).parts[0].function == ((found.first, found.last) if found is not None else ())
    script = functions(["import os", "def run():", "    os.abort()", "", "run()"], None, path="run.py")
    assert [shown(script.cited(*lines)) for lines in ((3,), (5,), (1, 5))] == [
        [(3, "run")], [(5, "")], [(1, ""), (2, "run")]]


def test_a_line_that_the_file_does_not_have_is_in_no_function() -> None:
    assert functions(nodes=None).cited(900) == Cited((CitedCode(900, ()),))
    assert functions().cited(15, 20).parts[1:] == (CitedCode(18, ()),)


@pytest.mark.parametrize(("header", "name"), [
    ("int CServer::Run(int argc)", "CServer::Run"), ("template<class T, int N> T *at(int i) const", "at"),
    ("Map::Map(int size) :", "Map::Map"), ("Map::~Map()", "Map::~Map"), ("auto run() -> int", "run"),
    ("static void\nrun(int a,\n\tint b)", "run"), ("// calls helper()\nvoid run() noexcept(true)", "run"),
    ("API(int) run(void)", ""), ("bool operator==(const Map &other) const", ""), ("\t: Base(size),", ""),
    ("DEFINE_HANDLER(run)\nvoid next()", ""),
])
def test_a_name_is_left_out_where_the_header_leaves_a_doubt(header, name) -> None:
    lines = [*header.split("\n"), "{", "\tother(1);", "}"]
    found = functions(lines, {node(FUNCTION, 1, len(lines))}).cited(len(lines) - 1).parts[0]
    assert (found.function, found.name) == ((1, len(lines)), name)


def test_the_text_of_a_file_is_searched_for_functions_once(monkeypatch) -> None:
    calls: Counter[str] = Counter()
    real = spans.function_extents
    monkeypatch.setattr(spans, "function_extents", lambda *args: (calls.update(["extents"]), real(*args))[1])
    server = functions(nodes=None)
    for line in range(1, len(SERVER)):
        server.cited(line)
        server.cited(line, line + 3)
    assert calls == {"extents": 1}
