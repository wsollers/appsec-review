"""SARIF code-flow ? ``dataflow_path`` correlation (rule ``graph-sarif-correlation/1``).

docs/architecture/code-graph-precomputation.md, section 4.8. Pure functions over one scope's graph
facts and accepted CodeQL ``tool_observation`` rows (``observations`` shards, payload ``flows`` from
``jobs/job_codeql_analysis/sarif.py``), plus, when the prioritization shard is accepted, its
``review_signal``/``review_flow_step`` rows.

For each path-problem observation and each ``(code_flow, thread_flow)``:

* the sink step must match a ``sink_site`` (its own span or its exact ``result.operand`` span, with
  contained/point/line fallback recorded as ``partial``) and the source step an ``entry_point``
  (SARIF line/column mapped to bytes through the accepted source, end column exclusive);
* candidate paths are the ``dataflow_path`` facts joining a matched entry point to a matched sink
  (or, when none does, continuing through a wrapper call whose interior argument step matches the
  SARIF final step exactly, also when that final step is a sink site of its own);
* each intermediate step matches a path step by exact byte span, else by start line (ambiguous), else
  it is unmatched. All exact ? ``bridged``; otherwise ``partial``; no candidate path ? ``broken``.

The best candidate per code flow is ``(state, unmatched, ambiguous, hop_count, identity)``-minimal. One
``DERIVED_FROM`` relation per (path, observation) carries every correlated code flow in order. A
``broken`` code flow whose sink matched is published as ``DERIVED_FROM`` from the ``sink_site`` with
state ``broken``; every broken flow is also returned in ``correlations`` so the job can publish it as a
gap, and counted by reason in ``summary["broken_breakdown"]``, apart for rules the graph does not
model. ``SAME_AS`` relates ``review_flow_step`` entities to the path they were mapped onto. Correlation is
not evidence by itself.
"""
from __future__ import annotations

from collections import Counter
from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import PurePosixPath
from typing import Any
from urllib.parse import unquote, urlparse

from appsec_review.graph.contract import Family, GraphFact
from appsec_review.graph.crosscheck import SourceFile
from appsec_review.retrieval.model import EntityKind, RelationKind, RelationRecord, canonical_json

CORRELATION_RULE = "graph-sarif-correlation/1"
METHOD_SPAN = "sarif-step-byte-span"
METHOD_LINE = "sarif-step-line-only"

# CodeQL queries, without their language, whose source and sink the graph's catalog covers: untrusted
# input that reaches a sink class. Flows of other rules (type confusion, object lifetime, placement new)
# start at a program construct the graph has no fact for, so they cannot have a path.
MODELLED_QUERIES = frozenset({
    "code-injection", "command-injection", "command-line-injection", "full-ssrf", "http-response-splitting",
    "ldap-injection", "log-injection", "partial-ssrf", "path-injection", "reflected-xss", "reflective-xss",
    "regex-injection", "request-forgery", "server-side-template-injection", "sql-injection",
    "tainted-format-string", "template-injection", "unbounded-write", "uncontrolled-allocation-size",
    "uncontrolled-process-operation", "unsafe-deserialization", "unvalidated-url-redirection",
    "url-redirection", "xml/xpath-injection", "xpath-injection", "xss", "xxe",
})
RULE_UNKNOWN = "unknown"

_SYSTEM_URI_PREFIXES = (
    "/usr/include/",
    "/usr/local/include/",
    "/usr/lib/",
    "/lib/",
    "/lib64/",
)
_WORKSPACE_PREFIXES = (
    "/scratch/workspace/",
    "scratch/workspace/",
    "/workspace/",
    "workspace/",
    "/opt/app/target/",
    "/target/source/",
    "/scratch/source/",
)


class CorrelationState(StrEnum):
    BRIDGED = "bridged"
    PARTIAL = "partial"
    BROKEN = "broken"


_RANK = {CorrelationState.BRIDGED: 0, CorrelationState.PARTIAL: 1, CorrelationState.BROKEN: 2}


@dataclass(frozen=True, slots=True)
class FlowCorrelation:
    observation: str
    code_flow: int
    thread_flow: int
    state: CorrelationState
    path: str | None
    sink_sites: tuple[str, ...]
    matched_steps: tuple[Mapping[str, Any], ...] = ()
    ambiguous_steps: tuple[Mapping[str, Any], ...] = ()
    unmatched_steps: tuple[int, ...] = ()
    reason: str | None = None

    def as_payload(self) -> dict[str, Any]:
        value: dict[str, Any] = {
            "code_flow": self.code_flow, "thread_flow": self.thread_flow, "state": self.state.value,
            "matched_steps": [dict(item) for item in self.matched_steps],
            "ambiguous_steps": [dict(item) for item in self.ambiguous_steps],
            "unmatched_steps": list(self.unmatched_steps),
        }
        if self.reason:
            value["reason"] = self.reason
        return value


@dataclass(frozen=True, slots=True)
class CorrelationResult:
    correlations: tuple[FlowCorrelation, ...]
    relations: tuple[RelationRecord, ...]
    summary: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class _Span:
    path: str
    sha256: str | None
    start_byte: int | None
    end_byte: int | None
    start_line: int
    start_column: int = 1
    has_span: bool = True


def _decode_uri_or_path(raw: str) -> str | None:
    text = raw.strip()
    if not text:
        return None
    if text.startswith("file:"):
        try:
            parsed = urlparse(text)
        except ValueError:
            return None
        if parsed.scheme != "file" or (parsed.netloc and parsed.netloc != "localhost"):
            return None
        if parsed.query or parsed.fragment:
            return None
        decoded = unquote(parsed.path).replace("\\", "/")
    else:
        if "://" in text:
            return None
        decoded = text.replace("\\", "/")
    if decoded.startswith("//"):
        return None
    parts = PurePosixPath(decoded).parts
    if ".." in parts:
        return None
    return decoded


def is_external_sarif_location(location: Mapping[str, Any] | None) -> bool:
    """Return True when a SARIF location points to an external system header or synthetic ``file:///`` node."""
    if not isinstance(location, Mapping) or location.get("path"):
        return False
    for holder in (
        location.get("physicalLocation") if isinstance(location.get("physicalLocation"), Mapping) else None,
        location.get("producer_location") if isinstance(location.get("producer_location"), Mapping) else None,
        location,
    ):
        if not isinstance(holder, Mapping):
            continue
        artifact = holder.get("artifactLocation")
        uri = artifact.get("uri") if isinstance(artifact, Mapping) else holder.get("uri")
        if not isinstance(uri, str) or not uri.strip():
            continue
        decoded = _decode_uri_or_path(uri)
        if decoded is None:
            continue
        norm = PurePosixPath(decoded).as_posix()
        if norm == "/" or any(norm.startswith(prefix) for prefix in _SYSTEM_URI_PREFIXES):
            return True
    return False


def normalize_sarif_path(
    location: Mapping[str, Any] | str | None,
    known_paths: Collection[str] = (),
) -> str | None:
    """Normalize a SARIF location or URI into a target-relative POSIX path, or ``None`` if unmappable."""
    known = set(known_paths) if known_paths and not isinstance(known_paths, (set, frozenset, Mapping)) else known_paths
    explicit_path_present = False
    raw_candidates: list[tuple[str, bool]] = []
    if isinstance(location, str):
        raw_candidates.append((location, True))
    elif isinstance(location, Mapping):
        raw_path = location.get("path")
        if isinstance(raw_path, str) and raw_path.strip():
            explicit_path_present = True
            raw_candidates.append((raw_path, True))
        phys = location.get("physicalLocation") if isinstance(location.get("physicalLocation"), Mapping) else None
        if phys is not None:
            art = phys.get("artifactLocation") if isinstance(phys.get("artifactLocation"), Mapping) else {}
            if isinstance(art.get("uri"), str) and art["uri"].strip():
                raw_candidates.append((art["uri"], False))
        art_top = location.get("artifactLocation") if isinstance(location.get("artifactLocation"), Mapping) else {}
        if isinstance(art_top.get("uri"), str) and art_top["uri"].strip():
            raw_candidates.append((art_top["uri"], False))
        prod = location.get("producer_location") if isinstance(location.get("producer_location"), Mapping) else {}
        prod_art = prod.get("artifactLocation") if isinstance(prod.get("artifactLocation"), Mapping) else {}
        if isinstance(prod_art.get("uri"), str) and prod_art["uri"].strip():
            raw_candidates.append((prod_art["uri"], False))
        if isinstance(location.get("uri"), str) and str(location["uri"]).strip():
            raw_candidates.append((str(location["uri"]), False))

    for raw, was_explicit in raw_candidates:
        decoded = _decode_uri_or_path(raw)
        if decoded is None:
            continue
        while decoded.startswith("./"):
            decoded = decoded[2:]
        if not decoded or decoded == "/":
            continue
        norm_abs = PurePosixPath(decoded).as_posix()
        if any(norm_abs.startswith(prefix) for prefix in _SYSTEM_URI_PREFIXES):
            continue
        if known and decoded in known:
            return decoded
        stripped = decoded
        for prefix in _WORKSPACE_PREFIXES:
            if stripped.startswith(prefix):
                stripped = stripped[len(prefix):]
                break
        while stripped.startswith("./"):
            stripped = stripped[2:]
        if not stripped or stripped in {".", "/"}:
            continue
        if PurePosixPath(stripped).is_absolute():
            candidate_rel = stripped.lstrip("/")
            if known and candidate_rel in known:
                return candidate_rel
            continue
        rel = PurePosixPath(stripped).as_posix()
        if not rel or rel == "." or ".." in PurePosixPath(rel).parts:
            continue
        if known:
            if rel in known:
                return rel
            if not was_explicit or not explicit_path_present:
                suffix_hits = [p for p in known if p.endswith("/" + rel)]
                if len(suffix_hits) == 1:
                    return suffix_hits[0]
        return rel
    return None


def _sarif_region_numbers(location: Mapping[str, Any]) -> tuple[int, int, int, int, bool] | None:
    phys = location.get("physicalLocation") if isinstance(location.get("physicalLocation"), Mapping) else {}
    prod = location.get("producer_location") if isinstance(location.get("producer_location"), Mapping) else {}
    region = (
        location.get("region") if isinstance(location.get("region"), Mapping)
        else phys.get("region") if isinstance(phys.get("region"), Mapping)
        else prod.get("region") if isinstance(prod.get("region"), Mapping)
        else {}
    )
    try:
        start_line = int(location.get("start_line") or location.get("line") or region.get("startLine") or 0)
        end_line = int(location.get("end_line") or region.get("endLine") or start_line)
        raw_sc = location.get("start_column") or location.get("column") or region.get("startColumn")
        raw_ec = location.get("end_column") or region.get("endColumn")
        start_column = int(raw_sc) if raw_sc is not None else 1
        end_column = int(raw_ec) if raw_ec is not None else start_column
    except (TypeError, ValueError):
        return None
    if start_line < 1:
        return None
    start_column = max(1, start_column)
    end_line = max(start_line, end_line)
    if end_line == start_line:
        end_column = max(start_column, end_column)
    has_span = (end_line > start_line) or (end_column > start_column)
    return start_line, end_line, start_column, end_column, has_span


def _sarif_start_line(location: Mapping[str, Any]) -> int:
    parsed = _sarif_region_numbers(location)
    return parsed[0] if parsed is not None else 0


def _sarif_span(location: Mapping[str, Any], sources: Mapping[str, SourceFile]) -> _Span | None:
    path = normalize_sarif_path(location, sources)
    if not path:
        return None
    parsed = _sarif_region_numbers(location)
    if parsed is None:
        return None
    start_line, end_line, start_column, end_column, has_span = parsed
    source = sources.get(path)
    sha = location.get("file_sha256")
    if source is None or (sha and sha != source.sha256):
        return _Span(path, sha, None, None, start_line, start_column, has_span)
    return _Span(
        path,
        source.sha256,
        source.offset(start_line, start_column),
        source.offset(end_line, end_column),
        start_line,
        start_column,
        has_span,
    )


def _fact_span(location: Mapping[str, Any] | Any) -> _Span | None:
    if location is None:
        return None
    get = location.get if isinstance(location, Mapping) else (lambda name, default=None: getattr(location, name, default))
    if not get("path"):
        return None
    sb, eb = get("start_byte"), get("end_byte")
    has_span = sb is not None and eb is not None and int(eb) > int(sb)
    return _Span(
        str(get("path")),
        get("file_sha256"),
        sb,
        eb,
        int(get("start_line") or 0),
        int(get("start_column") or 1),
        has_span,
    )


def _sink_spans(fact: GraphFact) -> tuple[_Span | None, _Span | None]:
    result = fact.payload.get("result") if isinstance(fact.payload.get("result"), Mapping) else {}
    operand = result.get("operand") if isinstance(result.get("operand"), Mapping) else {}
    own = _fact_span(fact.location)
    exact_op = _fact_span(operand["location"]) if operand.get("exact") is True and isinstance(operand.get("location"), Mapping) else None
    return own, exact_op


def _same_file(step: _Span | None, candidate: _Span | None) -> bool:
    if step is None or candidate is None or step.path != candidate.path:
        return False
    if step.sha256 and candidate.sha256 and step.sha256 != candidate.sha256:
        return False
    return True


def _match(step: _Span | None, candidate: _Span | None) -> str | None:
    if not _same_file(step, candidate):
        return None
    assert step is not None and candidate is not None
    if (step.has_span and step.start_byte is not None and step.end_byte is not None
            and (step.start_byte, step.end_byte) == (candidate.start_byte, candidate.end_byte)):
        return "span"
    return "line" if step.start_line == candidate.start_line else None


def _endpoint_sink_match(final: _Span | None, own: _Span | None, exact_operand: _Span | None) -> str | None:
    if _match(final, own) == "span" or _match(final, exact_operand) == "span":
        return "span"
    if final is None or final.start_byte is None:
        return None
    if (
        exact_operand is not None
        and _same_file(final, exact_operand)
        and final.end_byte is not None
        and exact_operand.start_byte is not None
        and exact_operand.end_byte is not None
        and exact_operand.start_byte <= final.start_byte <= final.end_byte <= exact_operand.end_byte
    ):
        return "contained"
    if not final.has_span:
        for cand in (exact_operand, own):
            if cand is None or not _same_file(final, cand):
                continue
            if (
                final.start_column > 1
                and cand.start_byte is not None
                and cand.end_byte is not None
                and cand.start_byte <= final.start_byte <= cand.end_byte
            ):
                return "point"
            if cand.start_line == final.start_line:
                return "line"
    return None


def _endpoint_entry_match(first: _Span | None, entry: _Span | None) -> str | None:
    if _match(first, entry) == "span":
        return "span"
    if first is None or first.start_byte is None or entry is None or not _same_file(first, entry):
        return None
    if (
        first.has_span
        and first.end_byte is not None
        and entry.start_byte is not None
        and entry.end_byte is not None
        and (
            (entry.start_byte <= first.start_byte <= first.end_byte <= entry.end_byte)
            or (first.start_byte <= entry.start_byte <= entry.end_byte <= first.end_byte)
        )
    ):
        return "contained"
    if not first.has_span:
        if (
            first.start_column > 1
            and entry.start_byte is not None
            and entry.end_byte is not None
            and entry.start_byte <= first.start_byte <= entry.end_byte
        ):
            return "point"
        if entry.start_line == first.start_line:
            return "line"
    return None


def _flow_groups(payload: Mapping[str, Any]) -> tuple[dict[tuple[int, int], list[Mapping[str, Any]]], int]:
    groups: dict[tuple[int, int], list[Mapping[str, Any]]] = {}
    unindexed = 0
    raw_flows = payload.get("flows")
    if isinstance(raw_flows, list) and raw_flows:
        for step in raw_flows:
            if not isinstance(step, Mapping):
                continue
            code_flow, thread_flow = step.get("code_flow"), step.get("thread_flow", 0)
            if not isinstance(code_flow, int) or not isinstance(thread_flow, int):
                unindexed += 1
                continue
            groups.setdefault((code_flow, thread_flow), []).append(step)
        for key in groups:
            groups[key].sort(key=lambda item: int(item.get("ordinal", 0) or 0))
        return groups, unindexed

    code_flows = payload.get("code_flows")
    if isinstance(code_flows, Sequence) and not isinstance(code_flows, (str, bytes)) and code_flows:
        for cf_index, flow in enumerate(code_flows):
            steps = (
                flow.get("steps")
                if isinstance(flow, Mapping)
                else (flow if isinstance(flow, Sequence) and not isinstance(flow, (str, bytes)) else ())
            )
            bucket: list[Mapping[str, Any]] = []
            for ordinal, step in enumerate(steps or (), start=1):
                if not isinstance(step, Mapping):
                    continue
                loc = step.get("location") if isinstance(step.get("location"), Mapping) else step
                bucket.append({
                    "code_flow": cf_index,
                    "thread_flow": int(step.get("thread_flow", 0) or 0),
                    "ordinal": int(step.get("ordinal", ordinal) or ordinal),
                    "location": loc,
                    "message": step.get("message", ""),
                })
            if bucket:
                bucket.sort(key=lambda item: int(item.get("ordinal", 0) or 0))
                groups[(cf_index, 0)] = bucket
        return groups, 0

    sarif_cfs = payload.get("codeFlows")
    if isinstance(sarif_cfs, Sequence) and not isinstance(sarif_cfs, (str, bytes)) and sarif_cfs:
        for cf_index, cf in enumerate(sarif_cfs):
            if not isinstance(cf, Mapping):
                continue
            tfs = cf.get("threadFlows")
            if not isinstance(tfs, Sequence) or isinstance(tfs, (str, bytes)):
                continue
            for tf_index, tf in enumerate(tfs):
                if not isinstance(tf, Mapping):
                    continue
                locs = tf.get("locations")
                if not isinstance(locs, Sequence) or isinstance(locs, (str, bytes)):
                    continue
                bucket = []
                for ordinal, tfl in enumerate(locs, start=1):
                    if not isinstance(tfl, Mapping):
                        continue
                    loc_obj = tfl.get("location") if isinstance(tfl.get("location"), Mapping) else tfl
                    phys = loc_obj.get("physicalLocation") if isinstance(loc_obj.get("physicalLocation"), Mapping) else loc_obj
                    msg_obj = loc_obj.get("message")
                    msg = msg_obj.get("text", "") if isinstance(msg_obj, Mapping) else str(msg_obj or "")
                    bucket.append({
                        "code_flow": cf_index,
                        "thread_flow": tf_index,
                        "ordinal": ordinal,
                        "location": phys,
                        "message": msg,
                    })
                if bucket:
                    groups[(cf_index, tf_index)] = bucket
        return groups, 0

    return groups, unindexed


def has_sarif_flows(row: Mapping[str, Any]) -> bool:
    payload = row.get("payload") if isinstance(row.get("payload"), Mapping) else row
    groups, unindexed = _flow_groups(payload)
    return bool(groups or unindexed)


def observation_paths(row: Mapping[str, Any], known_paths: Collection[str] = ()) -> set[str]:
    """All normalized target-relative paths referenced by a ``tool_observation`` and its code flows."""
    paths: set[str] = set()
    loc = row.get("location")
    if isinstance(loc, Mapping):
        norm = normalize_sarif_path(loc, known_paths)
        if norm:
            paths.add(norm)
    payload = row.get("payload") if isinstance(row.get("payload"), Mapping) else row
    groups, _ = _flow_groups(payload)
    for steps in groups.values():
        for step in steps:
            sloc = step.get("location") if isinstance(step.get("location"), Mapping) else step
            norm = normalize_sarif_path(sloc, known_paths)
            if norm:
                paths.add(norm)
    return paths


def _ordered_match(step: _Span | None, path_steps: Sequence[tuple[int, _Span | None]], previous: int) -> tuple[
        str | None, list[int]]:
    exact = [n for n, span in path_steps if _match(step, span) == "span"]
    if exact:
        later = [n for n in exact if n > previous]
        return ("span", [later[0]]) if later else (None, [])
    lines = [n for n, span in path_steps if n > previous and _match(step, span) == "line"]
    return ("line", lines) if lines else (None, [])


def _correlate_flow(
    steps: Sequence[Mapping[str, Any]],
    path: GraphFact,
    sources: Mapping[str, SourceFile],
    *,
    exact_source: bool = True,
    exact_sink: bool = True,
    sink_step_index: int | None = None,
) -> tuple[CorrelationState, list, list, list, list]:
    result = path.payload.get("result") or {}
    all_path_steps = [(int(item.get("n", index)), _fact_span(item.get("location")))
                      for index, item in enumerate(result.get("steps", ())) if isinstance(item, Mapping)]
    path_steps = all_path_steps if sink_step_index is None else all_path_steps[:sink_step_index + 1]
    matched: list[dict[str, Any]] = []
    ambiguous: list[dict[str, Any]] = []
    unmatched: list[int] = []
    per_step: list[tuple[str | None, list[int]]] = []
    last = len(steps) - 1
    previous = -1
    for index, step in enumerate(steps):
        ordinal = int(step.get("ordinal", index) or index)
        location = step.get("location") if isinstance(step.get("location"), Mapping) else step
        span = _sarif_span(location, sources)
        if index in (0, last):
            n = path_steps[0][0] if index == 0 and path_steps else path_steps[-1][0] if path_steps else index
            if n <= previous:
                unmatched.append(ordinal)
                per_step.append((None, []))
                continue
            previous = n
            is_exact = (
                exact_source and (exact_sink and sink_step_index is None if last == 0 else True)
                if index == 0
                else (exact_sink and sink_step_index is None)
            )
            role = "source" if index == 0 else "sink"
            if is_exact:
                matched.append({"ordinal": ordinal, "path_step": n, "method": METHOD_SPAN, "role": role})
                per_step.append(("span", [n]))
            else:
                ambiguous.append({"ordinal": ordinal, "path_steps": [n], "method": METHOD_LINE, "role": role})
                per_step.append(("line", [n]))
            continue
        method, found = _ordered_match(span, path_steps, previous)
        per_step.append((method, found))
        if method == "span":
            previous = found[0]
            matched.append({"ordinal": ordinal, "path_step": found[0], "method": METHOD_SPAN})
        elif method == "line":
            previous = found[0]
            ambiguous.append({"ordinal": ordinal, "path_steps": found, "method": METHOD_LINE})
        else:
            unmatched.append(ordinal)
    state = CorrelationState.BRIDGED if not ambiguous and not unmatched else CorrelationState.PARTIAL
    return state, matched, ambiguous, unmatched, per_step


def _broken_breakdown(broken: Sequence[tuple[str, str, bool]], modelled_rules: Collection[str]) -> dict[str, Any]:
    """Counts of ``(rule, reason, neither endpoint in the graph)``, apart for rules the graph does not model.

    A rule is modelled when its query is in ``MODELLED_QUERIES`` or one of its flows had both endpoints in
    the graph. A flow without a rule id counts as a mismatch: nothing shows that the graph lacks its rule.
    """
    def modelled(rule: str) -> bool:
        return rule == RULE_UNKNOWN or rule in modelled_rules or rule.partition("/")[2] in MODELLED_QUERIES

    def counted(values: Sequence[str]) -> dict[str, int]:
        return dict(sorted(Counter(values).items(), key=lambda item: (-item[1], item[0])))

    mismatched = [item for item in broken if modelled(item[0])]
    others = [item for item in broken if not modelled(item[0])]
    return {
        "reasons": counted([reason for _, reason, _ in broken]),
        "neither_endpoint": sum(1 for *_, neither in broken if neither),
        "mismatch": {"count": len(mismatched), "reasons": counted([reason for _, reason, _ in mismatched]),
                     "rules": counted([rule for rule, *_ in mismatched])},
        "rule_not_modelled": {"count": len(others), "rules": counted([rule for rule, *_ in others])},
    }


def correlate(facts: Sequence[GraphFact], observations: Sequence[Mapping[str, Any]], *,
              sources: Mapping[str, SourceFile],
              priority: Sequence[Mapping[str, Any]] | None = None) -> CorrelationResult:
    """Apply ``graph-sarif-correlation/1`` to one CodeQL scope.

    ``facts``: the scope's graph facts (``sink_site``, ``entry_point`` and ``dataflow_path`` are read).
    ``observations``: accepted SARIF ``tool_observation`` rows (``ShardSet.entities`` shape); rows
    without ``flows`` / ``code_flows`` / ``codeFlows`` are not path problems and are skipped, and rows
    whose normalized target paths lie wholly outside a non-empty ``sources`` mapping belong to another
    scope and are skipped without emitting false ``endpoint_unmapped`` gaps.
    """
    sinks = sorted(((fact.identity.value, *_sink_spans(fact)) for fact in facts
                    if fact.family is Family.SINK_SITE), key=lambda item: item[0])
    entries = sorted(((fact.identity.value, _fact_span(fact.location)) for fact in facts
                      if fact.family is Family.ENTRY_POINT), key=lambda item: item[0])
    paths = sorted((fact for fact in facts if fact.family is Family.DATAFLOW_PATH), key=lambda item: item.identity.value)
    by_endpoints: dict[tuple[str, str], list[GraphFact]] = {}
    by_entry: dict[str, list[GraphFact]] = {}
    for path in paths:
        result = path.payload.get("result") or {}
        source = result.get("source") if isinstance(result.get("source"), Mapping) else {}
        sink = result.get("sink") if isinstance(result.get("sink"), Mapping) else {}
        ep_id, sink_id = str(source.get("entry_point")), str(sink.get("sink_site"))
        by_endpoints.setdefault((ep_id, sink_id), []).append(path)
        by_entry.setdefault(ep_id, []).append(path)
    path_by_id = {path.identity.value: path for path in paths}
    scope_paths = set(sources)

    correlations: list[FlowCorrelation] = []
    step_maps: dict[tuple[str, int, int], tuple[str, list[Mapping[str, Any]], list]] = {}
    gaps: list[str] = []
    broken_flows: list[tuple[str, str, bool]] = []
    modelled_rules: set[str] = set()
    seen_observations: set[str] = set()
    for row in sorted(observations, key=lambda item: str(item.get("identity"))):
        if row.get("kind", EntityKind.TOOL_OBSERVATION.value) != EntityKind.TOOL_OBSERVATION.value:
            continue
        observation = str(row["identity"])
        if observation in seen_observations:
            continue
        seen_observations.add(observation)
        payload = row.get("payload") or {}
        if payload.get("producer") not in (None, "codeql") and not (
            payload.get("flows") or payload.get("code_flows") or payload.get("codeFlows")
        ):
            continue
        if scope_paths:
            obs_paths = observation_paths(row, scope_paths)
            if obs_paths and not (obs_paths & scope_paths):
                continue
        rule = str(payload.get("rule_id") or RULE_UNKNOWN)
        groups, unindexed = _flow_groups(payload)
        if unindexed:
            gaps.append(f"{observation}: {unindexed} flow steps lack code_flow indices and were not correlated")
        for (code_flow, thread_flow), steps in sorted(groups.items()):
            first_loc = steps[0].get("location") if isinstance(steps[0].get("location"), Mapping) else steps[0]
            final_loc = steps[-1].get("location") if isinstance(steps[-1].get("location"), Mapping) else steps[-1]
            first = _sarif_span(first_loc or {}, sources)
            final = _sarif_span(final_loc or {}, sources)

            exact_sinks = {identity for identity, own, op in sinks
                           if _endpoint_sink_match(final, own, op) == "span"}
            fallback_sinks = (
                set()
                if exact_sinks
                else {identity for identity, own, op in sinks
                      if _endpoint_sink_match(final, own, op) is not None}
            )
            matched_sinks = tuple(sorted(exact_sinks or fallback_sinks))

            exact_entries = {identity for identity, span in entries if _endpoint_entry_match(first, span) == "span"}
            fallback_entries = (
                set()
                if exact_entries
                else {identity for identity, span in entries if _endpoint_entry_match(first, span) is not None}
            )
            matched_entries = tuple(sorted(exact_entries or fallback_entries))

            candidate_specs: list[tuple[GraphFact, bool, bool, int | None]] = [
                (path, entry in exact_entries, sink in exact_sinks, None)
                for entry in matched_entries
                for sink in matched_sinks
                for path in by_endpoints.get((entry, sink), ())
            ]

            if matched_entries and matched_sinks:
                modelled_rules.add(rule)
            neither_endpoint = not matched_entries and not matched_sinks

            # Wrapper-call fallback: when a SARIF flow stops at a call-site argument that is an exact
            # interior step on a dataflow_path from the matched entry_point to an inner sink_site. The
            # call can be a sink_site itself (``new T[n]`` over a project's own ``operator new[]``), with
            # the stored paths only to the sinks inside the wrapper.
            if not candidate_specs and matched_entries and final is not None and final.start_byte is not None:
                wrapper_sinks: set[str] = set()
                for entry in matched_entries:
                    for path in by_entry.get(entry, ()):
                        res_blk = path.payload.get("result") or {}
                        raw_psteps = [item for item in res_blk.get("steps", ()) if isinstance(item, Mapping)]
                        for p_idx in range(1, max(1, len(raw_psteps) - 1)):
                            if _match(final, _fact_span(raw_psteps[p_idx].get("location"))) == "span":
                                candidate_specs.append((path, entry in exact_entries, False, p_idx))
                                sink_ref = str((res_blk.get("sink") or {}).get("sink_site") or "")
                                if sink_ref:
                                    wrapper_sinks.add(sink_ref)
                                break
                if wrapper_sinks:
                    matched_sinks = tuple(sorted(wrapper_sinks | set(matched_sinks)))

            reason = None
            if final is None or final.start_byte is None or first is None or first.start_byte is None:
                reason = "endpoint_unmapped"
            elif not matched_sinks:
                reason = "sink_unmatched"
            elif not matched_entries:
                reason = "source_unmatched"
            elif not candidate_specs:
                reason = "no_path"
            if reason is not None:
                broken_flows.append((rule, reason, neither_endpoint))
                correlations.append(FlowCorrelation(
                    observation, code_flow, thread_flow, CorrelationState.BROKEN, None, matched_sinks,
                    unmatched_steps=tuple(int(step.get("ordinal", index) or index) for index, step in enumerate(steps)),
                    reason=reason))
                continue
            scored = []
            for path, ex_src, ex_snk, snk_idx in candidate_specs:
                state, matched, ambiguous, unmatched, per_step = _correlate_flow(
                    steps, path, sources, exact_source=ex_src, exact_sink=ex_snk, sink_step_index=snk_idx
                )
                result = path.payload.get("result") or {}
                scored.append(((_RANK[state], len(unmatched), len(ambiguous), int(result.get("hop_count") or 0),
                                path.identity.value), state, path, matched, ambiguous, unmatched, per_step))
            _, state, path, matched, ambiguous, unmatched, per_step = min(scored, key=lambda item: item[0])
            correlations.append(FlowCorrelation(
                observation, code_flow, thread_flow, state, path.identity.value, matched_sinks, tuple(matched),
                tuple(ambiguous), tuple(unmatched)))
            step_maps[(observation, code_flow, thread_flow)] = (path.identity.value, steps, per_step)

    relations: list[RelationRecord] = []
    pairs: dict[tuple[str, str], list[FlowCorrelation]] = {}
    for item in correlations:
        if item.path is not None:
            pairs.setdefault((item.path, item.observation), []).append(item)
        else:
            for sink in item.sink_sites:
                pairs.setdefault((sink, item.observation), []).append(item)
    for (source_id, observation), items in sorted(pairs.items()):
        items = sorted(items, key=lambda value: (value.code_flow, value.thread_flow))
        overall = max((value.state for value in items), key=lambda state: _RANK[state])
        exact = overall is CorrelationState.BRIDGED
        ambiguity = None
        if not exact:
            ambiguity = "; ".join(
                f"code_flow {value.code_flow}.{value.thread_flow} {value.state.value}"
                + (f" ({value.reason})" if value.reason else
                   f" ({len(value.ambiguous_steps)} ambiguous, {len(value.unmatched_steps)} unmatched steps)")
                for value in items if value.state is not CorrelationState.BRIDGED)[:1024]
        confidence = {CorrelationState.BRIDGED: 1.0, CorrelationState.PARTIAL: 0.5, CorrelationState.BROKEN: 0.0}[overall]
        relations.append(RelationRecord(
            RelationKind.DERIVED_FROM, source_id, observation, exact, confidence, ambiguity,
            {"rule": CORRELATION_RULE, "state": overall.value, "code_flows": [value.as_payload() for value in items]}))

    same_as = 0
    if priority is not None:
        signals = {}
        for row in priority:
            payload = row.get("payload") or {}
            if row.get("kind") == EntityKind.REVIEW_SIGNAL.value and payload.get("category") == "semantic_path":
                signals[str(payload.get("path_id") or row.get("native_id"))] = payload
        flow_steps = sorted((row for row in priority if row.get("kind") == EntityKind.REVIEW_FLOW_STEP.value),
                            key=lambda item: str(item.get("identity")))
        for row in flow_steps:
            payload = row.get("payload") or {}
            signal = signals.get(str(payload.get("path_id")))
            if signal is None:
                continue
            key = (str(signal.get("observation")), signal.get("code_flow"), signal.get("thread_flow", 0))
            if key not in step_maps:
                continue
            path_id, steps, per_step = step_maps[key]
            ordinal = payload.get("ordinal")
            if not isinstance(ordinal, int) or not 0 <= ordinal < len(steps):
                continue
            sarif_location = steps[ordinal].get("location") if isinstance(steps[ordinal].get("location"), Mapping) else steps[ordinal]
            location = row.get("location") or {}
            if (
                normalize_sarif_path(location, sources),
                _sarif_start_line(location),
            ) != (
                normalize_sarif_path(sarif_location or {}, sources),
                _sarif_start_line(sarif_location or {}),
            ):
                continue
            method, found = per_step[ordinal]
            if method is None:
                continue
            result = path_by_id[path_id].payload.get("result") or {}
            spans = {int(item.get("n", index)): _fact_span(item.get("location"))
                     for index, item in enumerate(result.get("steps", ())) if isinstance(item, Mapping)}
            review_span = _fact_span(location)
            exact = (method == "span" and len(found) == 1 and review_span is not None and spans.get(found[0]) is not None
                     and _match(review_span, spans[found[0]]) == "span")
            relations.append(RelationRecord(
                RelationKind.SAME_AS, str(row["identity"]), path_id, exact, 1.0 if exact else 0.5,
                None if exact else (f"review flow step is mapped through SARIF step {ordinal} by "
                                    f"{METHOD_SPAN if method == 'span' else METHOD_LINE}; its own location is "
                                    "line-granular"),
                {"rule": CORRELATION_RULE, "method": METHOD_SPAN if method == "span" else METHOD_LINE,
                 "review_flow_ordinal": ordinal, "path_steps": list(found)}))
            same_as += 1

    unique: dict[str, RelationRecord] = {}
    for relation in sorted(relations, key=lambda item: (item.relation_id, canonical_json(item.payload or {}))):
        unique.setdefault(relation.relation_id, relation)
    states = {state.value: sum(1 for item in correlations if item.state is state) for state in CorrelationState}
    summary = {"rule": CORRELATION_RULE, "code_flows": len(correlations), "states": states,
               "same_as": same_as, "priority_available": priority is not None,
               "broken": [{"observation": item.observation, "code_flow": item.code_flow,
                           "thread_flow": item.thread_flow, "reason": item.reason}
                          for item in correlations if item.state is CorrelationState.BROKEN],
               "broken_breakdown": _broken_breakdown(broken_flows, modelled_rules),
               "gaps": list(dict.fromkeys(gaps))}
    return CorrelationResult(tuple(correlations), tuple(unique[key] for key in sorted(unique)), summary)
