"""One line per row of a caller, callee, path or sink list (``retrieval/short_rows.py``)."""
from __future__ import annotations

import json
from typing import Any

import pytest

from appsec_review.retrieval.short_rows import UNRESOLVED_CANDIDATE, columns, line_bytes, short_line
from appsec_review.review.labels import LabelTable


def _call(callee: dict[str, Any] | None = None, *, exact: bool | None = True, state: str = "agree", line: int = 12,
          caller: str = "Outer::go", secondary: dict[str, Any] | None = None, **row: Any) -> dict[str, Any]:
    result = {"caller": {"display": caller},
              "callee": {"display": "Outer::run", "dispatch": "direct", "candidate_count": 1, **(callee or {})}}
    if secondary:
        result["secondary"] = secondary
    payload = {"result": result, "cross_check": {"state": state}}
    if exact is not None:
        payload["exact"] = exact
    return {"identity": "asr:call_site:" + "a" * 64, "kind": "call_site", "payload": payload, "depth": 2,
            "location": {"path": "src/a.cpp", "start_line": line, "end_line": line}, **row}


@pytest.mark.parametrize(("row", "says"), [
    (_call(), "certain"),
    (_call({"dispatch": "external_undefined"}), "certain (target outside the code)"),
    (_call({"dispatch": "virtual_resolved", "candidate_count": 7}), "possible (1 of 7 targets)"),
    (_call({"dispatch": "unresolved_indirect", "candidate_count": 0}, exact=False), "possible (target unknown)"),
    (_call(closure_role=UNRESOLVED_CANDIDATE), "possible (target unknown)"),
    (_call(state="disagree"), "possible (tools disagree)"),
    (_call({"dispatch": "secondary_only"}, exact=False, secondary={"producer": "joern"}), "possible (only joern reports it)"),
    (_call({"dispatch": "secondary_only"}, exact=False, caller="Outer", secondary={"producer": "clangd"}),
     "declaration, not a call"),
    (_call({"dispatch": "secondary_only"}, exact=False, caller="Outer", secondary={"producer": "clangd"},
           matched_symbol={"exact": False}), "declaration, not a call (matched by name only)"),
    (_call(matched_symbol={"exact": False}), "possible (matched by name only)"),
    (_call(correlation={"exact": False}), "possible (correlated in part)"),
    (_call(exact=False), "possible"),
    (_call(exact=None), "unknown"),
])
def test_a_line_says_how_certain_the_rows_own_evidence_is(row: dict[str, Any], says: str) -> None:
    assert short_line(row, "callees", "Q3") == f"Q3 | Outer::run | src/a.cpp:12 | depth 2 | {says}"


def test_rows_of_one_name_in_one_file_differ_by_their_line() -> None:
    assert short_line(_call(line=12), "callers") != short_line(_call(line=90), "callers")
    ambiguous = _call(location={"path": "src/a.cpp", "start_line": 12, "end_line": 40, "ambiguous": True})
    assert "src/a.cpp:12-40" in short_line(ambiguous, "callers")
    assert "no place recorded" in short_line(_call(location=None), "callers")


def test_only_a_list_with_steps_has_a_depth() -> None:
    assert "depth unknown" in short_line(_call(depth=None), "callers")
    assert "depth" not in short_line(_call(), "sinks") and "This list has no depth." in columns("sinks")
    for mode in ("callers", "sinks"):
        assert "expand(label=...) gives the full row" in columns(mode)


def test_a_page_counts_what_a_line_takes_with_its_label() -> None:
    row = _call(caller="\u754c" * 20)
    assert line_bytes(row, "callers") >= len(json.dumps(short_line(row, "callers", "Q12345")))


def test_a_row_after_the_9999th_still_has_a_label_that_names_it() -> None:
    table = LabelTable({}, known=())
    refs = [f"asr:call_site:{n:064x}" for n in range(10_001)]
    labels = [table.add_retrieved(ref) for ref in refs]
    assert labels[-1] == "Q10001" and table.resolve("Q10001") == refs[-1]
    assert table.add_retrieved(refs[4]) == "Q5"  # The same fact keeps its label on a later page.
