"""``sink_site`` facts for the sinks that the alternate graph found by the written callee alone.

The later steps read sinks as facts and not as graph nodes. Synthesis lists each sink it stored without a fact behind
it, and each becomes a fact here or is counted in a gap. The facts are written after synthesis, so they never become
graph nodes a second time.
"""
from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import asdict, dataclass, field
import re
from pathlib import Path
from typing import Any, NamedTuple

from appsec_review.graph.catalog import LANGUAGE_ALIASES
from appsec_review.graph.contract import (
    AUTHORITY,
    CROSS_CHECK_RULE,
    GRAPH_FACT_SCHEMA,
    Coverage,
    CrossCheckState,
    Family,
    GraphFact,
    Producer,
    SinkClass,
    admissibility,
    fact_identity,
    validate_payload,
)
from appsec_review.graph.crosscheck import SourceFile
from appsec_review.retrieval.model import SourceLocation
from appsec_review.review.dispositions import FIRST_PARTY, SourceDispositions
from appsec_review.review.models import IntegrityError
from appsec_review.sql_execution import call_name

from .build_membership import COMPILED, NOT_COMPILED, NOT_COMPILED_GAP, UNKNOWN, file_membership, membership_gaps
from .scopes import scope_sources
from .syntactic_models import _span_location

GRAPH_SINK_RULE = "graph-sink-names/1"
BASIS = "written_name"
_NATIVE = frozenset({"cpp", "rust", "swift"})
_CLASSES: Mapping[str, tuple[SinkClass, str]] = {
    "command_injection": (SinkClass.COMMAND_EXECUTION, "CWE-78"),
    "sql_injection": (SinkClass.SQL_QUERY, "CWE-89"),
    "memory_safety": (SinkClass.MEMORY_WRITE, "CWE-120"),
    "deserialization": (SinkClass.DESERIALIZATION, "CWE-502"),
    "path_traversal": (SinkClass.PATH_ACCESS, "CWE-22"),
    "ssrf": (SinkClass.SERVER_SIDE_REQUEST, "CWE-918"),
    "crypto_misuse": (SinkClass.CRYPTO_MISUSE, "CWE-327"),
    "xss_or_template": (SinkClass.HTML_OUTPUT, "CWE-79"),
}


class NamedSink(NamedTuple):
    """One sink node without a fact, as synthesis stored it."""

    path: str
    line: int
    location: Mapping[str, Any] | None
    language: str
    sink_class: str
    callee: str
    function: str
    symbol: str | None


@dataclass
class ScopeFacts:
    scope: Mapping[str, Any]
    facts: list[GraphFact] = field(default_factory=list)
    gaps: list[str] = field(default_factory=list)


def _classified(sink: NamedSink) -> tuple[SinkClass, str] | None:
    name = call_name(sink.callee)
    if name in {"eval", "exec"} and sink.sink_class in {"command_injection", "deserialization"} and (
            sink.language not in _NATIVE and "child_process" not in sink.callee):
        return SinkClass.CODE_INJECTION, "CWE-95"
    if name == "render_template_string":
        return SinkClass.TEMPLATE_INJECTION, "CWE-1336"
    if sink.sink_class == "memory_safety" and sink.language not in _NATIVE:
        return None
    known = _CLASSES.get(sink.sink_class)
    if known is not None and known[0] is SinkClass.CRYPTO_MISUSE:
        lowered = name.lower()
        if "rand" in lowered or lowered.startswith("mt19937") or "random." in sink.callee:
            return known[0], "CWE-338"
        if re.search(r"md[45]|mdc2|sha1", lowered):
            return known[0], "CWE-328"
    return known


def _span(source: SourceFile, sink: NamedSink) -> tuple[int, int, bool] | None:
    """The bytes of the call, and if they were narrowed to its name. The graph may only have the block or the line."""
    location = sink.location or {}
    start, end = location.get("start_byte"), location.get("end_byte")
    if type(start) is not int or type(end) is not int or not 0 <= start < end <= source.size:
        if not 1 <= sink.line <= source.line_count:
            return None
        start = source.line_starts[sink.line - 1]
        end = source.line_starts[sink.line] - 1 if sink.line < source.line_count else source.size
    written = "".join(sink.callee.split()).encode()
    text = source.data[start:end]
    if not written:
        return None
    if b"".join(text[:4 * len(written) + 256].split()).startswith(written):
        return start, end, False
    simple = call_name(sink.callee).encode()
    for name in (written, simple):
        if not name:
            continue
        pattern = re.compile(
            rb"(?<![\w.:>])" * (name is written) + rb"(?<!\w)" + rb"\s*".join(
                re.escape(bytes([char])) for char in name) + rb"(?!\w)" + rb"(?=\s*[(<{])" * (name is simple))
        found = [match.span() for match in pattern.finditer(text)]
        if len(found) > 1 and 1 <= sink.line <= source.line_count:
            first = source.line_starts[sink.line - 1] - start
            last = source.line_starts[sink.line] - start if sink.line < source.line_count else len(text)
            found = [span for span in found if first <= span[0] < last]
        if len(found) == 1:
            return start + found[0][0], start + found[0][1], True
    return None


def _is_call_at(data: bytes, first: int, last: int, start: int, end: int) -> bool:
    """If a fact from `first` to `last` is about the call whose name is from `start` to `end`."""
    if start <= first < end:
        return True
    receiver = data[first:start]
    return first < start < last and receiver.count(b"(") == receiver.count(b")")


def _assign_scopes(sinks: Iterable[NamedSink], scopes: Sequence[Mapping[str, Any]], attempt_id: str,
                   ) -> dict[tuple[str, str], tuple[Mapping[str, Any], str | None, str | None]]:
    """Per path and language one scope, the file's hash in its plan and its build membership.

    Two builds can plan the same file, and one that compiled it knows more about it than one that did not.
    """
    wanted = {(sink.path, sink.language) for sink in sinks}
    rank = {COMPILED: 0, UNKNOWN: 1, NOT_COMPILED: 2, None: 1}
    chosen: dict[tuple[str, str], tuple[Mapping[str, Any], str | None, str | None]] = {}
    for scope in scopes:
        language = LANGUAGE_ALIASES.get(str(scope.get("language") or "").strip().lower(), "")
        membership = scope.get("build_membership") or {}
        compiled = membership.get("compiled")
        if compiled is not None:
            membership = {**membership, "compiled": frozenset(compiled)}
        for item in scope.get("files", ()):
            key = (str(item["path"]), language)
            if key not in wanted:
                continue
            state = file_membership(membership, key[0]) if language == "cpp" else None
            if key not in chosen or rank[state] < rank[chosen[key][2]]:
                chosen[key] = (scope, str(item["sha256"]), state)
    for key in wanted - chosen.keys():
        chosen[key] = ({"scope_id": f"syntactic-{key[1]}", "language": key[1], "build_unit_id": None,
                        "attempt_id": attempt_id}, None, UNKNOWN if key[1] == "cpp" else None)
    return chosen


def derive_sink_facts(
    sinks: Sequence[NamedSink],
    *,
    fact_spans: Mapping[str, Iterable[tuple[str, int, int]]],
    scopes: Sequence[Mapping[str, Any]],
    file_shas: Mapping[str, str],
    target_root: Path | None,
    snapshot: str,
    catalog_version: str,
    attempt_id: str,
    limit: int,
    dispositions: SourceDispositions | None = None,
    enable_swift: bool = False,
) -> tuple[list[ScopeFacts], list[str]]:
    """The facts per scope, and the counted reasons for the sinks that got none."""
    missing: Counter[tuple[str, str]] = Counter()
    by_file: defaultdict[tuple[str, str], list[NamedSink]] = defaultdict(list)
    for sink in sinks:
        if sink.language not in LANGUAGE_ALIASES:
            missing[sink.language, "no later step supports this language"] += 1
        elif sink.language == "swift" and not enable_swift:
            missing[sink.language, "Swift is not enabled for this run"] += 1
        elif dispositions is not None and dispositions.classify(sink.path) != FIRST_PARTY:
            missing[sink.language, "the file is not first-party source"] += 1
        else:
            by_file[sink.path, sink.language].append(sink)
    chosen = _assign_scopes((group[0] for group in by_file.values()), scopes, attempt_id)
    results: dict[str, ScopeFacts] = {}
    states: defaultdict[str, Counter[str]] = defaultdict(Counter)
    for key in sorted(by_file):
        path, language = key
        scope, sha, state = chosen[key]
        sha = sha or file_shas.get(path)
        try:
            if not sha:
                raise IntegrityError("no hash")
            source = scope_sources(target_root, [{"path": path, "sha256": sha}])[path]
        except (IntegrityError, OSError):
            missing[language, "the accepted source file could not be read"] += len(by_file[key])
            continue
        result = results.setdefault(str(scope["scope_id"]), ScopeFacts(scope))
        known = set(fact_spans.get(path, ()))
        seen: set[tuple[str, int, int]] = set()
        for sink in by_file[key]:
            classified = _classified(sink)
            if classified is None:
                missing[language, f"no fact class fits its sink class {sink.sink_class}"] += 1
                continue
            sink_class, cwe = classified
            span = _span(source, sink)
            if span is None:
                missing[language, "the call has no exact place in its file"] += 1
                continue
            start, end, narrowed = span
            location = _span_location(source, path, snapshot, start, end)
            place = (sink_class.value, location.start_byte, location.end_byte)
            if place in seen or any(name == place[0] and (last == end or narrowed and _is_call_at(
                    source.data, first, last, start, end)) for name, first, last in known):
                continue
            seen.add(place)
            if len(result.facts) >= limit:
                missing[language, f"its scope has more than {limit} of them"] += 1
                continue
            if state is not None:
                states[str(scope["scope_id"])][state] += 1
            result.facts.append(_fact(sink, sink_class, cwe, location, scope, state, snapshot, catalog_version))
    for scope_id, result in results.items():
        result.gaps = membership_gaps(result.scope.get("build_membership"), Family.SINK_SITE.value, states[scope_id])
    gaps = [f"graph_sink_without_fact: {language}: {count} sink(s) of the graph have no sink_site fact, so they are not "
            f"tagged: {reason}" for (language, reason), count in sorted(missing.items())]
    return [results[key] for key in sorted(results) if results[key].facts], gaps


def _fact(sink: NamedSink, sink_class: SinkClass, cwe: str, location: SourceLocation, scope: Mapping[str, Any],
          state: str | None, snapshot: str, catalog_version: str) -> GraphFact:
    scope_id = str(scope["scope_id"])
    build_unit = scope.get("build_unit_id")
    if state == COMPILED:
        build_unit = (scope.get("build_membership") or {}).get("build_unit_id") or build_unit
    elif state == NOT_COMPILED:
        build_unit = None
    display = " ".join(sink.callee.split())[:200]
    model = f"graph.sink.{sink_class.value}"
    payload: dict[str, Any] = {
        "schema": GRAPH_FACT_SCHEMA,
        "family": Family.SINK_SITE.value,
        "producer": {"name": Producer.TREE_SITTER.value, "tool_version": GRAPH_SINK_RULE, "export_pack_sha256": None,
                     "catalog_version": catalog_version, "rule_version": GRAPH_SINK_RULE},
        "scope": {"scope_id": scope_id, "language": str(scope["language"]), "build_unit_id": build_unit,
                  "component_id": None},
        "exact": True,
        "coverage_status": (Coverage.PARTIAL if state == NOT_COMPILED else Coverage.COMPLETE).value,
        "gaps": [NOT_COMPILED_GAP] if state == NOT_COMPILED else [],
        "cross_check": {"rule": CROSS_CHECK_RULE, "state": CrossCheckState.NOT_COVERED.value, "producers": []},
        "result": {
            "sink_class": sink_class.value, "cwe_family": cwe, "api": {"display": display, "declared_in": None},
            "argument_index": None, "display": display, "operand": {"location": None, "exact": False},
            "enclosing_function": {"symbol": sink.symbol, "display": sink.function[:200]},
            "dominating_sanitizer_count": 0, "catalog_rule": model, "model": model, "models": [model],
            "basis": BASIS, "resolution_tier": "syntactic_fallback",
            **({"build_membership": state} if state is not None else {}),
        },
        "upstream": [{"index": "source", "shard_id": f"{scope_id}:{sink.path}"[:128],
                      "sha256": location.file_sha256}],
        "authority": AUTHORITY,
    }
    payload["admissibility"] = admissibility(payload)
    validate_payload(payload)
    identity = fact_identity(Family.SINK_SITE, snapshot, {
        "scope_id": scope_id, "path": sink.path, "start_byte": location.start_byte, "end_byte": location.end_byte,
        "sink_class": sink_class.value, "argument_index": -1})
    return GraphFact(identity, f"{display} [{sink_class.value}]"[:256], payload, location)


def publish_sink_facts(results: Iterable[ScopeFacts], publish: Callable[..., dict[str, Any]],
                       **common: Any) -> list[dict[str, Any]]:
    """One more ``sink_site`` shard for each scope that got facts."""
    return [publish(
        scope=result.scope, family=Family.SINK_SITE, entities=[fact.to_entity() for fact in result.facts], relations=(),
        area=f"graph:{result.scope['scope_id']}:sink_site", status=(Coverage.PARTIAL if result.gaps else
                                                                    Coverage.COMPLETE).value,
        gaps=result.gaps, shard_id=f"graph-{result.scope['scope_id']}-sink_site-graph", **common) for result in results]


__all__ = ["GRAPH_SINK_RULE", "NamedSink", "ScopeFacts", "derive_sink_facts", "publish_sink_facts"]
