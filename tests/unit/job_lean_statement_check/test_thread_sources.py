"""What the question about other threads and signal handlers shows, and what it says was searched."""
from __future__ import annotations

from dataclasses import replace
from pathlib import Path
from typing import Any

from appsec_review.jobs.job_lean_statement_check.questions import about_assumption
from appsec_review.jobs.job_lean_statement_check.sources import Code, SourceFiles
from appsec_review.lean.determination.identity import OutsideSource
from appsec_review.lean.determination.inventory import FunctionFingerprint
from appsec_review.lean.determination.statement_check import StatementCheckRequest
from appsec_review.lean.extract.manifest import one_thread
from tests.unit.job_lean_statement_check.scene import write_source
from tests.unit.lean_determination.examples import PATH, Target, function, sha

SOURCE = """\
#include <thread>
int parse(const char *p, unsigned long n) {
    return n ? p[0] : 0;
}
void evict() {
    entries.clear();
}
void refresh() {
    std::thread worker([] { evict(); });
    worker.join();
}
void on_signal(int) {
    running = 0;
}
int main() {
    signal(2, on_signal);
    maintenance();
    return parse("a", 1);
}
void maintenance() {
    system("true");
}
"""


def _function(name: str, first: int, last: int, callees: tuple[str, ...] = (), **changes: Any) -> FunctionFingerprint:
    return function(name, first, name, callees, end_line=last, source_text_sha256=None, **changes)


PARSE = _function("parse", 2, 4)
EVICT = _function("evict", 5, 7)
REFRESH = _function("refresh", 8, 11, ("thread_constructor",))
LAMBDA = _function("refresh_lambda", 9, 9, ("evict",), qualified_name="refresh()::$_0")
CONSTRUCTOR = _function("thread_constructor", 130, 150, outside=OutsideSource("build image", sha("image")),
                        source_path="usr/include/c++/13/bits/std_thread.h",
                        external_callees=("_ZNSt6thread15_M_start_threadE",))
ON_SIGNAL = _function("on_signal", 12, 14, address_taken=True)
MAIN = _function("main", 15, 19, ("maintenance", "parse"), external_callees=("signal",))
MAINTENANCE = _function("maintenance", 20, 22, external_callees=("system",))


def _asked(root: Path, *functions: FunctionFingerprint) -> tuple[StatementCheckRequest, str]:
    """The question about ``parse``, and all source it shows."""
    bare = Target(functions=functions, scope=("parse",), called=())
    condition = one_thread("parse", "parse", bare.graph)
    scene = replace(bare, generated=(("parse", condition),))
    code = Code(scene.contract, scene.manifest, scene.graph, SourceFiles(write_source(root, SOURCE)), 60_000)
    (task,) = about_assumption(code, condition.assumption_id)
    return task.request, "\n".join(row.text for row in task.request.excerpts)


def _found(request: StatementCheckRequest) -> str:
    (note,) = (row for row in request.omitted if "was searched" in row)
    return note.partition("Found: ")[2]


def test_a_thread_started_through_a_library_template_is_traced_to_the_code_that_starts_it(tmp_path: Path) -> None:
    request, shown = _asked(tmp_path, PARSE, EVICT, REFRESH, LAMBDA, CONSTRUCTOR)
    assert _found(request) == f"refresh ({PATH}:8)."
    assert "std::thread worker" in shown
    assert "entries.clear();" in shown, "what the thread's lambda calls"


def test_a_signal_handler_is_shown_with_the_function_that_installs_it(tmp_path: Path) -> None:
    request, shown = _asked(tmp_path, PARSE, ON_SIGNAL, MAIN, MAINTENANCE)
    assert _found(request) == f"main ({PATH}:15)."
    assert "running = 0;" in shown


def test_the_request_says_so_when_nothing_starts_a_thread(tmp_path: Path) -> None:
    request, shown = _asked(tmp_path, PARSE, EVICT, ON_SIGNAL, replace(MAIN, external_callees=()), MAINTENANCE)
    assert _found(request) == "none."
    assert "return parse(" in shown and "running = 0;" not in shown and "entries.clear();" not in shown
