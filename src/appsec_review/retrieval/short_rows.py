"""One line per row for the long lists: code graph rows, tool results and the context of a review unit.

A reviewer that reads a list decides from each row whether it needs the fact behind it, so the row says only which
fact it is, where it is, how far from the subject and whether the graph is certain of it. ``expand(label=...)`` gives
the full row. The lookup itself uses the same line to fill a page by bytes, so that a page holds as many rows as fit.
"""
from __future__ import annotations

from collections.abc import Mapping
import json
from typing import Any

from appsec_review.review.fact_summary import is_own_declaration, summarize_fact

# The lists that can be long. Guards, ranges and summaries are few per subject and are quoted as they are.
SHORT_MODES = frozenset({"callers", "callees", "paths", "sarif_path", "sinks", "entry_points"})
DEPTH_MODES = frozenset({"callers", "callees"})
OBSERVATIONS = "observations"       # tool results, when a list of them has more rows than fit in full
CONTEXT = "context"                 # what is indexed about a review unit; its rows are not index entities
SEPARATOR = " | "
MAX_NAME_CHARS = 200
UNRESOLVED_CANDIDATE = "unresolved_indirect_candidate"
# Goes with every statement about callers or callees, so that none reads as "nothing calls it".
GRAPH_MISSES = ("the graph can miss calls in lambdas, through pointers, virtual methods, macros or library templates "
                "like std::make_unique, and from code it does not cover")
# What the label adds to a line: ``Q12345 | ``, and the comma and space between two rows.
_LABEL_BYTES = len("Q12345" + SEPARATOR) + len(", ")


def _mapping(value: Any) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def certainty(row: Mapping[str, Any]) -> str:
    """``certain``, ``possible (why)`` or ``unknown``, from what the row's own evidence records."""
    payload = _mapping(row.get("payload"))
    result = _mapping(payload.get("result"))
    callee = _mapping(result.get("callee"))
    dispatch, count = callee.get("dispatch"), callee.get("candidate_count")
    if row.get("closure_role") == UNRESOLVED_CANDIDATE or dispatch == "unresolved_indirect":
        return "possible (target unknown)"
    match = _mapping(row.get("matched_symbol"))
    by_name = bool(match) and match.get("exact") is not True
    if dispatch == "secondary_only" and is_own_declaration(payload):
        return "declaration, not a call" + (" (matched by name only)" if by_name else "")
    if by_name:
        return "possible (matched by name only)"
    if _mapping(row.get("correlation")).get("exact") is False:
        return "possible (correlated in part)"
    if dispatch == "secondary_only":
        producer = _mapping(result.get("secondary")).get("producer")
        return f"possible (only {producer} reports it)" if isinstance(producer, str) and producer else "possible"
    if _mapping(payload.get("cross_check")).get("state") == "disagree":
        return "possible (tools disagree)"
    if isinstance(count, int) and count > 1:
        return f"possible (1 of {count} targets)"
    exact = payload.get("exact")
    if exact is False:
        return "possible"
    if exact is not True:
        return "unknown"
    return "certain (target outside the code)" if dispatch == "external_undefined" else "certain"


def _clipped(text: str) -> str:
    text = " ".join(text.split())
    return text if len(text) <= MAX_NAME_CHARS else text[:MAX_NAME_CHARS - 1] + "\u2026"


def _message(payload: Mapping[str, Any]) -> str:
    for key in ("message", "rationale", "summary", "description"):
        value = payload.get(key)
        value = value.get("text") if isinstance(value, Mapping) else value
        if isinstance(value, str) and value.strip():
            return _clipped(value)
    named = [value for key in ("category", "procedure", "record_kind", "scan_outcome")
             if isinstance(value := payload.get(key), str) and value]
    return _clipped(", ".join(named)) if named else "no message recorded"


def _observation_line(row: Mapping[str, Any]) -> list[str]:
    rule = row.get("rule_id")
    rule = rule if isinstance(rule, str) and rule not in ("", "unknown") else row.get("name")
    state = _mapping(row.get("lead_state"))
    severity = _mapping(row.get("reported_severity")).get("value") or "unknown"
    marks = [str(severity), *(["suppressed"] if state.get("suppressed") else []),
             *(["duplicate"] if state.get("duplicate_of") else [])]
    return [_clipped(f"{row.get('scanner') or 'unknown'} {rule or 'unknown rule'}"), _place(row), ", ".join(marks),
            _message(_mapping(row.get("payload")))]


def _context_line(row: Mapping[str, Any]) -> list[str]:
    path, line, name = row.get("path"), row.get("line"), row.get("name") or row.get("tag")
    kind = str(row.get("role") or row.get("kind"))
    place = "no place recorded" if not path else str(path) if not line else \
        f"{path}:{line}-{row['end_line']}" if row.get("end_line") else f"{path}:{line}"
    parts = [kind if not name or name == kind else _clipped(f"{kind} {name}")]
    if (count := row.get("count")) is None:
        return [*parts, place]
    if "files" in row:
        place = f"{row['files']} files"
    lines = row.get("lines")
    return [*parts, f"\u00d7{count}", f"{path}:{lines}" if path and lines else place]


def _name(row: Mapping[str, Any], mode: str) -> str:
    payload = _mapping(row.get("payload"))
    side = _mapping(_mapping(payload.get("result")).get({"callers": "caller", "callees": "callee"}.get(mode, "")))
    name = side.get("display")
    if not isinstance(name, str) or not name.strip():
        name = summarize_fact(str(row.get("kind")), payload)
    return _clipped(name)


def _place(row: Mapping[str, Any]) -> str:
    location = _mapping(row.get("location"))
    path, line = location.get("path"), location.get("start_line")
    if not isinstance(path, str) or not path:
        return "no place recorded"
    if not isinstance(line, int):
        return path
    end = location.get("end_line")
    # An ambiguous location names the range the fact lies in; its first line alone would point at the wrong code.
    return f"{path}:{line}-{end}" if location.get("ambiguous") and isinstance(end, int) and end != line \
        else f"{path}:{line}"


def short_line(row: Mapping[str, Any], mode: str, label: str | None = None) -> str:
    """``Q12 | CServer::Foo | src/engine/server/server.cpp:123 | depth 2 | certain``."""
    parts = [] if label is None else [label]
    if mode == OBSERVATIONS:
        return SEPARATOR.join([*parts, *_observation_line(row)])
    if mode == CONTEXT:
        return SEPARATOR.join([*parts, *_context_line(row)])
    parts += [_name(row, mode), _place(row)]
    if mode in DEPTH_MODES:
        depth = row.get("depth")
        parts.append(f"depth {depth}" if isinstance(depth, int) else "depth unknown")
    return SEPARATOR.join([*parts, certainty(row)])


def line_bytes(row: Mapping[str, Any], mode: str) -> int:
    """What one row takes in a page, label and separator included."""
    return len(json.dumps(short_line(row, mode))) + _LABEL_BYTES


def full_bytes(row: Mapping[str, Any]) -> int:
    return len(json.dumps(row, sort_keys=True, default=str)) + _LABEL_BYTES


def not_listed(mode: str, answer: Mapping[str, Any], ask: str = "repeat this request") -> list[str]:
    """What the first page of a cell's list of calls says about calls that are not in it.

    ``answer`` is what the graph lookup returned and ``ask`` the request that takes its ``unknown_target_cursor``.
    """
    if (none := answer.get("no_call_recorded")) is None:
        return []
    callers = mode == "callers"
    said = [f"the graph records no call {'of' if callers else 'by'} this function, which does not mean that "
            f"{'nothing calls it' if callers else 'it calls nothing'}"] if none else []
    said.append(GRAPH_MISSES)
    if answer.get("unknown_target_cursor"):
        said.append(f"recorded calls with an unknown target, not in this list: {answer['list_totals']['unknown_target']}. "
                    "Any of them might call this function, and they are the same for every function of this program. "
                    f"To list them, {ask} with unknown_target_cursor as its cursor")
    return said


def columns(mode: str, *, unknown_targets: bool = False) -> str:
    """What the parts of a line mean. A page says it once."""
    if mode == OBSERVATIONS:
        return ("label | tool and rule | place | severity the tool reports | message. A tool result is not a confirmed "
                "finding. This list has no depth. Results on the lines of this package come first, then those nearest "
                "to them in the same files, then the others. expand(label=...) gives the full row of any line.")
    if mode == CONTEXT:
        return ("label | kind and name | place. This list has no depth. Entries on the lines of this package come "
                "first, then those nearest to them in the same files, then the rest of the component by file. A line "
                "with \u00d7N and a label U... stands for N entries: the same entry repeated, or one kind or tag in one "
                "file with its line numbers. expand(label=\"U...\") lists every one of them; long lists of line numbers "
                "are shortened to a range, and it gives them all. expand(label=...) of any other line gives the full "
                "row.")
    name = {"callers": "calling function", "callees": "called function"}.get(mode, "fact")
    place = "place of the call" if mode in DEPTH_MODES else "place of the fact"
    if mode in DEPTH_MODES:
        steps = "depth (calls away from the subject), "
        order = ("These calls have an unknown target: any of them might call the subject, and they are the same for every "
                 "function of this program. Their depth is only the depth at which their part of the program was "
                 "reached." if unknown_targets else "Nearest first.")
    else:
        steps, order = "", "This list has no depth."
    return (f"label | {name} | {place} | {steps}certain or possible. {order} "
            "expand(label=...) gives the full row of any line.")


__all__ = ["CONTEXT", "DEPTH_MODES", "GRAPH_MISSES", "OBSERVATIONS", "SHORT_MODES", "certainty", "columns", "full_bytes",
           "line_bytes", "not_listed", "short_line"]
