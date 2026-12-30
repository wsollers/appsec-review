"""A tool's own reported source-to-sink path in a review package (``package-tool-path/1``).

A tool observation may carry the steps the tool itself reported (``flows``, a SARIF ``codeFlows`` result). When
no accepted ``dataflow_path`` graph fact correlates with them, the package still carries the steps, as the tool's
report and nothing more: ``graph_verified`` is false, the neighborhood stays call-depth bounded, and no sink,
entry point or guard fact is derived from them.

Everything here is a pure function of the observation payload. The steps are bounded twice: when the record is
made (``MAX_PATHS_PER_LEAD``, ``MAX_STEPS``) and again, by tier, when a package or view is over its byte budget.
The first and the last step of a shown path are always kept, and every bound is counted in the record.
"""
from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from itertools import zip_longest
from pathlib import PurePosixPath
from typing import Any

from appsec_review.review.secret_redaction import redact_message_for_request, redact_path_field

TOOL_PATH_RULE = "appsec-review/package-tool-path/1"
MAX_PATHS_PER_LEAD = 2
MAX_PATHS = 4                      # of one package: the paths of merged leads
MAX_STEPS = 12
MAX_STEP_MESSAGE = 160
MAX_FILE_NAME = 120
# (paths, steps per path) of each package byte-budget tier; the last keeps one path's source and sink.
PACKAGE_TIERS = ((MAX_PATHS, MAX_STEPS), (MAX_PATHS, 6), (MAX_PATHS, 2), (1, 2))
_EVIDENCE_TIERS = ((MAX_PATHS_PER_LEAD, MAX_STEPS), (1, 2))

GAP_UNMATCHED = "tool_path_unmatched"
GAP_BOUNDED = "tool_path_bounded"
GAP_UNMAPPED = "tool_path_unmapped"
GAP_OMITTED = "tool_path_omitted"
GAP_NOT_READ = "tool_path_unavailable"
GAP_PREFIX = "tool_path_"


def _groups(payload: Mapping[str, Any]) -> tuple[list[tuple[tuple[int, int], list[Mapping[str, Any]]]], int]:
    # Imported here: ``graph.correlate`` reaches the review modules that import this one.
    from appsec_review.graph.correlate import _flow_groups

    groups, unindexed = _flow_groups(payload)
    return [(key, groups[key]) for key in sorted(groups) if groups[key]], unindexed


def unconfirmed_name(location: Mapping[str, Any]) -> str | None:
    """The base name of the file a step without an accepted source location was reported in, if any."""
    producer = location.get("producer_location")
    artifact = location.get("artifactLocation")
    candidates = location.get("candidates")
    names = [
        *(candidates if isinstance(candidates, Sequence) and not isinstance(candidates, (str, bytes)) else ()),
        producer.get("outside_target_path") if isinstance(producer, Mapping) else None,
        artifact.get("uri") if isinstance(artifact, Mapping) else None,
    ]
    for item in names:
        value = item.get("path") if isinstance(item, Mapping) else item
        if isinstance(value, str):
            name = PurePosixPath(value.replace("\\", "/")).name
            if name:
                return redact_path_field(name)[:MAX_FILE_NAME]
    return None


def _place(step: Mapping[str, Any]) -> tuple[str, int] | None:
    location = step.get("location")
    if not isinstance(location, Mapping):
        return None
    path, line = location.get("path"), location.get("start_line")
    if not isinstance(path, str) or not path or isinstance(line, bool) or not isinstance(line, int) or line < 1:
        return None
    return path, line


def _kept_steps(places: Sequence[tuple[str, int] | None], limit: int) -> list[int]:
    """Positions of the steps kept: the first and last, then the middle from both ends, new places first."""
    count = len(places)
    if count <= limit:
        return list(range(count))
    chosen = {0, count - 1}
    seen = {places[0], places[-1], None}
    middle = [index for pair in zip_longest(range(1, (count + 1) // 2), range(count - 2, (count - 1) // 2, -1))
              for index in pair if index is not None]
    middle = list(dict.fromkeys(middle))
    for index in middle:
        if len(chosen) >= limit:
            break
        if places[index] not in seen:
            seen.add(places[index])
            chosen.add(index)
    for index in middle:
        if len(chosen) >= limit:
            break
        chosen.add(index)
    return sorted(chosen)


def _kept_paths(groups: Sequence[tuple[tuple[int, int], list[Mapping[str, Any]]]], limit: int
                ) -> list[tuple[tuple[int, int], list[Mapping[str, Any]]]]:
    """The first reported path, then paths from a source not shown yet, then the rest in reported order."""
    kept, rest, sources = [], [], set()
    for item in groups:
        first = item[1][0]
        source = _place(first) or str(first.get("message"))
        (rest if source in sources else kept).append(item)
        sources.add(source)
    return sorted([*kept, *rest][:limit], key=lambda item: item[0])


def compact_tool_path(observation_id: str, tool: str, payload: Mapping[str, Any],
                      sources: Mapping[str, str]) -> dict[str, Any] | None:
    """The bounded record of the paths one observation reports, or None when it reports no usable step.

    ``sources`` maps an accepted source path to its source file identity; a shown step in such a file lets the
    view read the lines around it, verified against the file hash the step was reported for.
    """
    groups, unindexed = _groups(payload)
    if not groups:
        return None
    paths: list[dict[str, Any]] = []
    files: dict[str, dict[str, str]] = {}
    shown = _kept_paths(groups, MAX_PATHS_PER_LEAD)
    for (code_flow, thread_flow), steps in shown:
        places = [_place(step) for step in steps]
        rows = []
        for index in _kept_steps(places, MAX_STEPS):
            step, place = steps[index], places[index]
            location = step.get("location") if isinstance(step.get("location"), Mapping) else {}
            message = step.get("message")
            row: dict[str, Any] = {
                "step": index + 1,
                "role": "sink" if index == len(steps) - 1 else "source" if index == 0 else "step",
                "path": place[0] if place else None, "line": place[1] if place else None,
                "message": redact_message_for_request(message, bound=MAX_STEP_MESSAGE) if isinstance(message, str) else None,
            }
            if place is None:
                name = unconfirmed_name(location)
                if name:
                    row["unconfirmed_file"] = name
            elif place[0] in sources and isinstance(location.get("file_sha256"), str):
                files.setdefault(place[0], {"ref": sources[place[0]], "sha256": location["file_sha256"]})
            rows.append(row)
        paths.append({"ref": observation_id, "tool": tool, "code_flow": code_flow, "thread_flow": thread_flow,
                      "step_count": len(steps), "omitted_steps": len(steps) - len(rows), "steps": rows})
    return _record(paths, files, omitted_paths=len(groups) - len(shown), unindexed_steps=unindexed)


def _record(paths: list[dict[str, Any]], files: Mapping[str, Mapping[str, str]], *, omitted_paths: int,
            unindexed_steps: int) -> dict[str, Any]:
    used = {step["path"] for item in paths for step in item["steps"]}
    return {"rule": TOOL_PATH_RULE, "basis": "reported_by_tool", "graph_verified": False,
            "files": {path: dict(files[path]) for path in sorted(files) if path in used},
            "paths": paths, "omitted_paths": omitted_paths, "unindexed_steps": unindexed_steps}


def merge_tool_paths(records: Iterable[Mapping[str, Any] | None]) -> dict[str, Any] | None:
    """The paths of the leads of one package: every lead's first path before any lead's second."""
    found = [record for record in records if record is not None]
    if not found:
        return None
    ordered = [path for turn in zip_longest(*(record["paths"] for record in found)) for path in turn
               if path is not None]
    files: dict[str, Mapping[str, str]] = {}
    for record in found:
        for path, item in record["files"].items():
            files.setdefault(path, item)
    return _record(ordered[:MAX_PATHS], files,
                   omitted_paths=sum(record["omitted_paths"] for record in found) + len(ordered[MAX_PATHS:]),
                   unindexed_steps=sum(record["unindexed_steps"] for record in found))


def reduce_tool_path(record: Mapping[str, Any], paths: int, steps: int) -> dict[str, Any]:
    """``record`` cut to ``paths`` paths of ``steps`` steps, with the omissions counted again."""
    kept = []
    for item in record["paths"][:paths]:
        places = [(row["path"], row["line"]) if row["path"] else None for row in item["steps"]]
        rows = [item["steps"][index] for index in _kept_steps(places, steps)]
        kept.append({**item, "steps": rows, "omitted_steps": item["step_count"] - len(rows)})
    return _record(kept, record["files"], omitted_paths=record["omitted_paths"] + len(record["paths"]) - len(kept),
                   unindexed_steps=record["unindexed_steps"])


def _bound_text(call_depth: int | None) -> str:
    return f"; the neighborhood is bounded by call depth {call_depth}" if call_depth is not None else ""


def tool_path_gap(record: Mapping[str, Any], call_depth: int | None) -> str:
    """The one gap of a package that carries a tool path: what it is not, and what was left out of it."""
    parts = [f"{GAP_UNMATCHED}: the tool's own reported path is provided but not matched to the code graph"
             f"{_bound_text(call_depth)}"]
    steps = sum(item["omitted_steps"] for item in record["paths"])
    if steps or record["omitted_paths"]:
        parts.append(f"{GAP_BOUNDED}: {steps} step(s) and {record['omitted_paths']} path(s) left out")
    unmapped = sum(1 for item in record["paths"] for row in item["steps"] if row["path"] is None)
    if unmapped or record["unindexed_steps"]:
        text = f"{GAP_UNMAPPED}: {unmapped} shown step(s) without an accepted source location"
        if record["unindexed_steps"]:
            text += f", {record['unindexed_steps']} step(s) without a path number not shown"
        parts.append(text)
    return "; ".join(parts)


def omitted_tool_path_gap(record: Mapping[str, Any], call_depth: int | None) -> str:
    """The gap of a package too full for even one path's source and sink."""
    count = len(record["paths"]) + record["omitted_paths"]
    return (f"{GAP_OMITTED}: the tool's own {count} reported path(s) left out to respect max_package_bytes"
            f"{_bound_text(call_depth)}")


def unread_tool_path_gap(call_depth: int) -> str:
    return (f"{GAP_NOT_READ}: the tool reported path steps for this lead but they could not be supplied"
            f"{_bound_text(call_depth)}")


def bounded_evidence_rows(row: Any) -> Iterable[tuple[Any, str]]:
    """Ever smaller copies of a retrieved ``tool_observation`` row, each with the gap naming what it left out.

    Yields nothing for a row without ``flows``. Only the flows shrink; the row and its other fields are the same.
    """
    if not isinstance(row, Mapping):
        return
    entity = row.get("entity") if isinstance(row.get("entity"), Mapping) else row
    payload = entity.get("payload")
    if entity.get("kind") != "tool_observation" or not isinstance(payload, Mapping):
        return
    if not isinstance(payload.get("flows"), list) or not payload["flows"]:
        return
    groups, _unindexed = _groups(payload)
    if not groups:
        return
    total = len(payload["flows"])
    for max_paths, max_steps in _EVIDENCE_TIERS:
        flows = []
        shown = _kept_paths(groups, max_paths)
        for (code_flow, thread_flow), steps in shown:
            places = [_place(step) for step in steps]
            for index in _kept_steps(places, max_steps):
                step, place = steps[index], places[index]
                location = step.get("location") if isinstance(step.get("location"), Mapping) else {}
                message = step.get("message")
                item: dict[str, Any] = {
                    "ordinal": step.get("ordinal"), "code_flow": code_flow, "thread_flow": thread_flow,
                    "message": redact_message_for_request(message, bound=MAX_STEP_MESSAGE) if isinstance(message, str) else None,
                    "location": {"path": place[0] if place else None, "start_line": place[1] if place else None}}
                name = unconfirmed_name(location) if place is None else None
                if name:
                    item["unconfirmed_file"] = name
                flows.append(item)
        smaller = {**payload, "flows": flows}
        if isinstance(payload.get("supporting_relations"), list):
            ordinals = {item["ordinal"] for item in flows if isinstance(item["ordinal"], int)}
            smaller["supporting_relations"] = [item for item in payload["supporting_relations"]
                                               if isinstance(item, int) and item in ordinals]
        changed = {**entity, "payload": smaller}
        gap = (f"{GAP_BOUNDED}: {total - len(flows)} of {total} reported step(s) and {len(groups) - len(shown)} "
               f"path(s) left out to fit the result limit; the first and last step of each shown path are kept")
        yield ({**row, "entity": changed} if entity is not row else changed), gap


__all__ = [
    "GAP_BOUNDED", "GAP_NOT_READ", "GAP_OMITTED", "GAP_PREFIX", "GAP_UNMAPPED", "GAP_UNMATCHED", "MAX_PATHS",
    "MAX_PATHS_PER_LEAD", "MAX_STEPS", "PACKAGE_TIERS", "TOOL_PATH_RULE", "bounded_evidence_rows",
    "compact_tool_path", "merge_tool_paths", "omitted_tool_path_gap", "reduce_tool_path", "tool_path_gap",
    "unconfirmed_name", "unread_tool_path_gap",
]
