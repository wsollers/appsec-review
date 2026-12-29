"""When tree-sitter's functions confirm the program store's, and when they don't."""
from __future__ import annotations

from contextlib import closing
from dataclasses import asdict
from types import SimpleNamespace

import pytest

from appsec_review.indexing.store import open_shard
from appsec_review.retrieval import INDEX_SCHEMA, EntityRecord, SourceLocation
from appsec_review.retrieval.index import IndexBuilder, IndexIdentity
from appsec_review.retrieval.model import EntityKind, LogicalIdentity
from appsec_review.review import line_owners as lines
from appsec_review.review.line_owners import Function, Node, ParsedFile, read_parsed
from appsec_review.review.reach_judgment_estimate import FolderSources
from appsec_review.review.reach_judgment_sources import AcceptedFunctionSources

DEFINITION, LAMBDA = "function_definition", "lambda_expression"


def node(kind, first, last, column=0):
    """A node from the column of its first line to the end of its last line, less its column."""
    return Node(kind, first, last, first * 100 + column, last * 100 + 99 - column)


OUTER = node(DEFINITION, 10, 30)
INNER = node(LAMBDA, 15, 20, 8)
RUN, CALLBACK = Function("CServer::Run", 10, 30), Function("CServer::Run::(lambda)", 15, 20)


@pytest.mark.parametrize("line, nodes, functions, doubt", [
    (12, [OUTER], [RUN], None),
    (12, [OUTER], [RUN._replace(first=12)], None),                          # another first line: a template line, a macro
    (12, [OUTER], [RUN._replace(last=31)], lines.OTHER_FUNCTION),
    (12, [OUTER, INNER], [RUN], None),
    # A lambda without a row of its own: the store gives the function around it.
    (17, [OUTER, INNER], [RUN], lines.OTHER_FUNCTION),
    (15, [OUTER, INNER], [RUN], lines.OTHER_FUNCTION),
    (20, [OUTER, INNER], [RUN], lines.OTHER_FUNCTION),
    (17, [OUTER, INNER], [CALLBACK], None),
    (15, [OUTER, INNER], [RUN, CALLBACK], None),
    (15, [OUTER, INNER], [CALLBACK], lines.OTHER_FUNCTION),
    (17, [OUTER, INNER], [RUN, CALLBACK], lines.OTHER_FUNCTION),
    # Everything on one line: both functions have the same lines, so only the number of them tells.
    (5, [node(DEFINITION, 5, 5), node(LAMBDA, 5, 5, 20)], [Function("f", 5, 5)], lines.OTHER_FUNCTION),
    (5, [node(DEFINITION, 5, 5), node(LAMBDA, 5, 5, 20)], [Function("f", 5, 5), Function("f::(lambda)", 5, 5)], None),
    (5, [node(DEFINITION, 5, 5), node(LAMBDA, 5, 5, 20)], [Function("f<int>", 5, 5), Function("f<char>", 5, 5)], lines.OTHER_FUNCTION),
    (5, [node(DEFINITION, 5, 5), node(LAMBDA, 5, 5, 20)],
     [Function("f<map<int, vector<int>>>", 5, 5), Function("f<map<char, vector<int>>>", 5, 5)], lines.OTHER_FUNCTION),
    # A member of a class inside a function, and a class that the parser took for a function.
    (15, [OUTER, node(DEFINITION, 15, 20)], [Function("Local::Get", 15, 20)], None),
    (15, [OUTER, node(DEFINITION, 15, 20)], [RUN], lines.OTHER_FUNCTION),
    (12, [node(DEFINITION, 1, 90), OUTER], [RUN], None),
    # No function at all: one that a macro makes, or a declaration.
    (12, [], [RUN], lines.NO_FUNCTION),
    (12, [node("preproc_function_def", 11, 14)], [RUN], lines.IN_MACRO),
    (12, [OUTER, node("preproc_def", 12, 12)], [RUN], lines.IN_MACRO),
    # What the parser couldn't read.
    (12, [OUTER, node("ERROR", 11, 13)], [RUN], lines.NOT_PARSED),
    (12, [OUTER, node("ERROR", 25, 26)], [RUN], None),
    (12, [OUTER, node("ERROR", 1, 90)], [RUN], None),
    (12, [node("ERROR", 1, 90)], [RUN], lines.NOT_PARSED),
])
def test_the_line_has_to_be_in_the_functions_that_the_store_gives(line, nodes, functions, doubt):
    assert ParsedFile(set(nodes)).doubt(line, functions, lambda *_: False) == doubt


def test_a_file_that_was_parsed_only_in_part_confirms_nothing():
    assert ParsedFile({OUTER}, cut=True).doubt(12, [RUN], lambda *_: True) == lines.NOT_PARSED


@pytest.mark.parametrize("line, asked", [(12, None), (14, (13, 16)), (18, (17, 20)), (15, (15, 15))])
def test_code_under_a_condition_counts_only_if_the_build_runs_some_of_it(line, asked):
    """Lines 13 to 20 are ``#if``, with ``#else`` at 17 and one more condition at 15 that has its own ``#else`` at 16."""
    nested = {node("preproc_if", 15, 16, 4), node("preproc_else", 16, 16, 5)}
    file = ParsedFile({OUTER, node("preproc_ifdef", 13, 20), node("preproc_else", 17, 20, 2), *nested})
    for runs in (True, False):
        given = []
        doubt = file.doubt(line, [RUN], lambda *place, runs=runs: given.append(place) or runs)
        assert given == ([asked] if asked else []) and doubt == (None if runs or not asked else lines.CONDITIONAL)
    # A header's guard is around the whole function, not in it.
    assert ParsedFile({OUTER, node("preproc_ifdef", 1, 90)}).doubt(line, [RUN], lambda *_: False) is None


def shard(root, files, digest="b" * 64):
    """An accepted output of the parser: per path its nodes and its coverage gap."""
    builder = IndexBuilder(root / "syntax.sqlite", name="analysis", fingerprint="f" * 64, target_snapshot="snapshot")
    for path, (nodes, gap) in files.items():
        builder.add_coverage(path, "partial" if gap else "complete", gap)
        for kind, first, last, start, end in nodes:
            identity = LogicalIdentity.derive(EntityKind.AST_NODE, "snapshot", {"at": [path, kind, start]})
            builder.add_entity(EntityRecord(identity, f"{path}:{start}", kind, kind, {}, SourceLocation(
                "snapshot", path, digest, start, end, first, last, 1, 2, {}, "exact", 1.0)))
    builder.add_coverage("cfg:src/other.cpp", "unavailable", "no parser")
    return asdict(IndexIdentity("analysis", INDEX_SCHEMA, builder.build(), "f" * 64, "syntax.sqlite",
                                {"job": "job_tree_sitter_ast"}))


def test_the_parsed_files_come_from_the_runs_accepted_output(tmp_path):
    given = shard(tmp_path, {
        "src/Net/run.cpp": ([OUTER, INNER, node("call_expression", 12, 12)], None), "src/empty.cpp": ([], None),
        "src/big.cpp": ([OUTER], "parse diagnostics present; node limit reached")})
    with closing(open_shard(tmp_path, given)) as opened:
        parsed = read_parsed([opened])
    assert {path: (file.nodes, file.versions, file.cut) for path, file in parsed.items()} == {
        "src/Net/run.cpp": ({OUTER, INNER}, {"b" * 64}, False), "src/empty.cpp": (set(), set(), False),
        "src/big.cpp": ({OUTER}, {"b" * 64}, True)}

    (tmp_path / "src/Net").mkdir(parents=True)
    (tmp_path / "src/Net/run.cpp").write_text("void Run();\n")
    without, given_output = FolderSources(tmp_path), FolderSources(tmp_path, [tmp_path / "syntax.sqlite"])
    assert without.parsed("src/Net/run.cpp", name="Run").doubt(1, [RUN], lambda *_: False) is None
    assert given_output.parsed("src/Net/run.cpp", name="Run") is None       # the text isn't the one that was parsed

    class Core:
        limits, run_root = SimpleNamespace(max_results=100), tmp_path
        indexes = {"analysis": [given, {**given, "relative_path": "gone.sqlite", "producer": {"job": "job_cpp_symbol_index"}}]}
        version = "b" * 64

        def find(self, *, path=None, **_):
            at = [place for place in ("src/Net/run.cpp", "src/new.cpp") if path in (None, place)]
            return {"status": "ok", "pagination": {"next_cursor": None}, "results": [
                {"identity": place, "name": "Run", "payload": {"kind": "function"}, "location": {"path": place, "start_line": 1}}
                for place in at]}

        def read_source_lines(self, *, identity):
            return {"location": {"path": identity, "start_line": 1, "file_sha256": self.version}, "lines": ["a"]}, None

    sources = AcceptedFunctionSources(Core(), job_id="job")
    assert sources.parsed("SRC\\net\\run.cpp", name="Run").nodes == {OUTER, INNER}
    assert sources.parsed("src/new.cpp", name="Run") is None            # the parser didn't see it

    changed = Core()
    changed.version = "c" * 64
    assert AcceptedFunctionSources(changed, job_id="job").parsed("src/Net/run.cpp", name="Run") is None
