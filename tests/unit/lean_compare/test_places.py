"""Which lines count as reached by an agreed input."""

import pytest

from appsec_review.lean.compare.judge import Run
from appsec_review.lean.compare.places import Path, Places, stop_line


def block(*lines, call=None, kind="code"):
    return {"kind": kind, "lines": [["/target/a.cpp", n] for n in lines], "call": call, "pad": False}


#: if (x) { use(); y = 1; } else { ... } with one block for each part.
TABLE = [block(1, 2), block(3, 4, call=1), block(5), block(6, 7), block(7, kind="report"), block(3, kind="unwind")]


def lines(*cases, catches=False):
    places = Places(TABLE, catches)
    for case in cases:
        places.add(*case)
    ((_, reached, missed),) = places.lines()
    return list(reached), list(missed)


@pytest.mark.parametrize("path, status, stop, reached", [
    (Path((0, 1, 3)), "ok", None, [1, 2, 3, 4, 6, 7]),
    # The model stopped at line 6, wherever the native program went from there.
    (Path((0, 2, 3, 1)), "ub", ("/target/a.cpp", 6), [1, 2, 5, 6]),
    (Path((0, 2, 3)), "ub", None, []),
    (Path((0, 2)), "ub", ("/target/a.cpp", 6), []),
    # A report block begins only after the check that found the error.
    (Path((0, 4)), "ub", ("/target/a.cpp", 7), []),
    # The last new block can have ended at its call, and one entered twice was complete the first time.
    (Path((0, 1)), "threw", None, [1, 2, 3]),
    (Path((0, 1), frozenset({1})), "threw", None, [1, 2, 3, 4]),
    (Path((0, 1, 2)), "aborted", None, [1, 2, 3, 4, 5]),
])
def test_lines_up_to_where_the_run_certainly_got(path, status, stop, reached):
    assert lines((path, status, stop))[0] == reached


@pytest.mark.parametrize("status, catches, reached", [
    ("ok", False, [1, 2, 3, 4, 6, 7]), ("ok", True, [1, 2, 3, 6, 7]), ("threw", False, [1, 2, 3, 6, 7]),
])
def test_an_inner_call_may_have_left_a_block_at_its_call(status, catches, reached):
    assert lines((Path((0, 1, 3), frozenset({0})), status), catches=catches)[0] == reached


def test_a_line_that_one_of_its_blocks_did_not_reach_is_in_both_lists():
    table = [block(1), block(2), block(2, 3), block(4, kind="unwind")]
    places = Places(table, False)
    places.add(Path((0, 1)), "ok")
    places.add(None, "ok")
    assert places.lines() == [("/target/a.cpp", (1, 2), (2, 3))]
    assert places.returned == 2
    assert Places(None).lines() is None


def test_an_error_in_a_called_function_is_at_the_line_of_the_call():
    where = {("f", 0): ("/target/x/../a.cpp", 6), ("g", 1): ("/target/b.cpp", 9)}.get
    frames = [["_Z1gv", "/target/b.cpp", 9], ["_Z1fv", "/target/a.cpp", 4], ["_Z1fv", "/target/a.cpp", 5]]
    report = Run("report", report={"tool": "asan", "message": "", "frames": frames})
    fine = Run("ok")

    def stop(site, native):
        return stop_line(Run("ub", site=site), native, "f", "_Z1fv", where, set())

    assert stop(("f", 0), fine) == ("/target/a.cpp", 6)
    assert stop(("g", 1), report) == ("/target/a.cpp", 4)
    assert stop(("g", 1), fine) is None
    assert stop(("g", 1), Run("ok", memory=report)) == ("/target/a.cpp", 4)
    # The sanitizer stopped at another place, so its line says nothing about the model's.
    assert stop(("f", 0), report) == ("/target/a.cpp", 6)
    other = Run("report", report={"tool": "asan", "message": "", "frames": [["_Z1gv", "/target/b.cpp", 10], *frames[1:]]})
    assert stop(("g", 1), other) is None
