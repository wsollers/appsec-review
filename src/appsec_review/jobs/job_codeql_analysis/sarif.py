from __future__ import annotations

from appsec_review.review.dispositions import FIRST_PARTY, SourceDispositions

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import PurePosixPath
import re
from typing import Any
from urllib.parse import unquote, urlparse

from appsec_review.retrieval.model import sanitize_producer_data
from appsec_review.provenance import json_selector


NORMALIZER_IDENTITY = "appsec-review/codeql-sarif-normalizer/4"


@dataclass(frozen=True, slots=True)
class MappedLocation:
    path: str | None
    file_sha256: str | None
    start_line: int
    end_line: int
    start_column: int
    end_column: int
    confidence: float
    ambiguous: bool
    candidates: tuple[str, ...]
    producer_location: Mapping[str, Any]


def _region(physical: Mapping[str, Any]) -> tuple[int, int, int, int]:
    value = physical.get("region") if isinstance(physical.get("region"), Mapping) else {}
    try:
        start_line = max(1, int(value.get("startLine", 1)))
        end_line = max(start_line, int(value.get("endLine", start_line)))
        start_column = max(1, int(value.get("startColumn", 1)))
        end_column = max(start_column, int(value.get("endColumn", start_column)))
    except (TypeError, ValueError):
        return 1, 1, 1, 1
    return start_line, end_line, start_column, end_column


_CODEQL_SOURCE_ROOT_BASE_IDS = frozenset({"%SRCROOT%", "SRCROOT"})
_CONTAINER_SYSTEM_PREFIXES = (
    "/usr/include/",
    "/usr/local/include/",
    "/usr/lib/",
    "/lib/",
    "/lib64/",
)
_WINDOWS_DRIVE_URI_RE = re.compile(r"^[A-Za-z]:[\\/]")
_WINDOWS_NORMALIZED_PREFIX_RE = re.compile(r"^/?([A-Za-z]):(?:/(.*))?$")
_WINDOWS_SYSTEM_SEGMENTS = (
    "/program files/microsoft visual studio/",
    "/program files (x86)/microsoft visual studio/",
    "/program files/windows kits/",
    "/program files (x86)/windows kits/",
)


def _normalized_source_prefixes(source_prefixes: Sequence[str]) -> tuple[str, ...]:
    normalized: list[str] = []
    for raw in source_prefixes:
        if not isinstance(raw, str) or not raw.strip():
            continue
        clean = raw.strip()
        if clean.lower().startswith("file://"):
            try:
                parsed = urlparse(clean)
            except ValueError:
                continue
            if parsed.scheme != "file" or parsed.netloc:
                continue
            clean = unquote(parsed.path)
        clean = clean.replace("\\", "/").rstrip("/")
        if not clean or ".." in PurePosixPath(clean).parts:
            continue
        win_match = _WINDOWS_NORMALIZED_PREFIX_RE.match(clean)
        if win_match:
            drive, rest = win_match.group(1), (win_match.group(2) or "").strip("/")
            suffix = f"/{rest}/" if rest else "/"
            for letter in (drive, drive.upper(), drive.lower()):
                for candidate in (f"/{letter}:{suffix}", f"{letter}:{suffix}"):
                    if candidate not in normalized:
                        normalized.append(candidate)
            continue
        if clean.startswith("/"):
            stripped = clean.strip("/")
            if stripped:
                candidate = f"/{stripped}/"
                if candidate not in normalized:
                    normalized.append(candidate)
    return tuple(normalized)


def _decode_sarif_uri(uri: object) -> str | None:
    if not isinstance(uri, str):
        return None
    try:
        parsed = urlparse(uri)
    except ValueError:
        return None
    path = unquote(parsed.path).replace("\\", "/")
    if (parsed.scheme not in {"", "file"} or parsed.netloc or parsed.query or parsed.fragment
            or ".." in PurePosixPath(path).parts or path.startswith("//")):
        return None
    return path


def _implicit_source_root(root: str) -> str | None:
    clean = root.replace("\\", "/").strip("/")
    if clean in {"", "."}:
        return "/scratch/workspace/"
    if PurePosixPath(clean).is_absolute():
        return None
    parts = PurePosixPath(clean).parts
    if ".." in parts:
        return None
    joined = "/".join(part for part in parts if part not in {"", "."})
    return f"/scratch/workspace/{joined}/" if joined else "/scratch/workspace/"


def _based_path(artifact: Mapping[str, Any], bases: object, *, root: str = ".") -> str | None:
    """Resolve only the referenced base chain; cycles are bounded by the supplied base inventory."""
    path, base_id = _decode_sarif_uri(artifact["uri"]), artifact.get("uriBaseId")
    if path is None:
        return None
    visited: set[str] = set()
    while not PurePosixPath(path).is_absolute():
        if not isinstance(base_id, str) or base_id in visited:
            return None
        visited.add(base_id)
        if isinstance(bases, Mapping) and base_id in bases:
            base = bases[base_id]
            if not isinstance(base, Mapping):
                return None
            if "uri" not in base and "uriBaseId" not in base and base_id in _CODEQL_SOURCE_ROOT_BASE_IDS:
                prefix = _implicit_source_root(root)
                next_base_id = None
            else:
                raw_base_uri = base.get("uri", "")
                if (
                    base_id in _CODEQL_SOURCE_ROOT_BASE_IDS
                    and isinstance(raw_base_uri, str)
                    and _WINDOWS_DRIVE_URI_RE.match(raw_base_uri)
                ):
                    norm_base = "/" + unquote(raw_base_uri).replace("\\", "/").lstrip("/")
                    prefix = None if ".." in PurePosixPath(norm_base).parts else norm_base
                else:
                    prefix = _decode_sarif_uri(raw_base_uri)
                next_base_id = base.get("uriBaseId")
            if prefix is None:
                return None
        elif base_id in _CODEQL_SOURCE_ROOT_BASE_IDS:
            prefix = _implicit_source_root(root)
            if prefix is None:
                return None
            next_base_id = None
        else:
            return None
        # Decode once before interpreting directory separators; every originalUriBaseIds entry
        # names a base directory even when the producer omits a trailing slash.
        directory = PurePosixPath(prefix)
        path = (directory / path).as_posix() if path else prefix
        base_id = next_base_id
    return path


def _is_system_header_location(physical: Mapping[str, Any], mapped: MappedLocation) -> bool:
    if mapped.path is not None or mapped.ambiguous:
        return False
    artifact = physical.get("artifactLocation")
    uri = artifact.get("uri") if isinstance(artifact, Mapping) else None
    if not isinstance(artifact, Mapping) or "uriBaseId" in artifact or not isinstance(uri, str) or "\\" in uri:
        return False
    decoded = _decode_sarif_uri(uri)
    if decoded is None or not PurePosixPath(decoded).is_absolute():
        return False
    normalized = PurePosixPath(decoded).as_posix()
    if any(normalized.startswith(prefix) for prefix in _CONTAINER_SYSTEM_PREFIXES):
        return True
    lowered = normalized.lower()
    if re.match(r"^/[a-z]:/", lowered):
        after_drive = lowered[3:]
        return any(after_drive.startswith(seg) for seg in _WINDOWS_SYSTEM_SEGMENTS)
    return False


@dataclass(frozen=True, slots=True)
class AcceptedSources:
    """Accepted source hashes by exact path, with a case-insensitive lookup for Windows builds."""
    accepted: Mapping[str, str]
    casefold: Mapping[str, tuple[str, ...]]

    @classmethod
    def of(cls, files: "Sequence[Mapping[str, Any]] | AcceptedSources") -> "AcceptedSources":
        if isinstance(files, cls):
            return files
        accepted = {str(item["path"]): str(item["sha256"]) for item in files}
        buckets: dict[str, list[str]] = {}
        for path in accepted:
            buckets.setdefault(path.casefold(), []).append(path)
        return cls(accepted, {key: tuple(sorted(paths)) for key, paths in buckets.items()})


def is_outside_target(location: Mapping[str, Any] | None) -> bool:
    producer = location.get("producer_location") if isinstance(location, Mapping) else None
    return (isinstance(producer, Mapping) and not location.get("path")
            and producer.get("outside_target") is True)


def map_location(physical: Mapping[str, Any], *,
                 files: Sequence[Mapping[str, Any]] | AcceptedSources,
                 root: str, uri_bases: object = None,
                 source_prefixes: Sequence[str] = (),
                 catalog: Callable[[], AcceptedSources] | None = None) -> MappedLocation:
    """Map a producer location to an accepted source file.

    ``files`` holds only the scope's own language suffixes. A compiler or extractor also reports
    locations in files outside that list (C++ inline files, scripts inside HTML), so a location
    ``files`` cannot place is looked up by exact path in the whole accepted ``catalog`` before it
    counts as outside the target.
    """
    mapped = _map_location(physical, files=files, root=root, uri_bases=uri_bases,
                           source_prefixes=source_prefixes)
    if catalog is None or mapped.path is not None or mapped.producer_location.get("outside_target") is not True:
        return mapped
    wider = _map_location(physical, files=catalog(), root=root, uri_bases=uri_bases,
                          source_prefixes=source_prefixes, exact_only=True)
    return wider if wider.path is not None or wider.ambiguous else mapped


def _map_location(physical: Mapping[str, Any], *,
                  files: Sequence[Mapping[str, Any]] | AcceptedSources,
                  root: str, uri_bases: object = None,
                  source_prefixes: Sequence[str] = (), exact_only: bool = False) -> MappedLocation:
    artifact = physical.get("artifactLocation")
    region = _region(physical)
    producer = sanitize_producer_data({"artifactLocation": artifact, "region": physical.get("region", {})})
    if not isinstance(artifact, Mapping) or not isinstance(artifact.get("uri"), str):
        return MappedLocation(None, None, *region, 0.0, False, (), producer)
    uri = str(artifact["uri"])
    configured_prefixes = _normalized_source_prefixes(source_prefixes) if source_prefixes else ()
    bare_windows_drive = bool(configured_prefixes and _WINDOWS_DRIVE_URI_RE.match(uri))
    if bare_windows_drive:
        raw = unquote(uri).replace("\\", "/")
    else:
        try:
            parsed = urlparse(uri)
        except ValueError:
            return MappedLocation(None, None, *region, 0.0, False, (), producer)
        if parsed.scheme not in {"", "file"} or parsed.netloc:
            return MappedLocation(None, None, *region, 0.0, False, (), producer)
        raw = unquote(parsed.path if parsed.scheme == "file" else uri).replace("\\", "/")
    if ".." in PurePosixPath(raw).parts or raw.startswith("//"):
        return MappedLocation(None, None, *region, 0.0, False, (), producer)
    sources = AcceptedSources.of(files)
    accepted, casefold_buckets = sources.accepted, sources.casefold

    def _resolve_candidate(cand: str) -> MappedLocation | None:
        if cand in accepted:
            return MappedLocation(cand, accepted[cand], *region, 1.0, False, (cand,), producer)
        ci_matches = casefold_buckets.get(cand.casefold())
        if ci_matches:
            if len(ci_matches) == 1:
                canon = ci_matches[0]
                return MappedLocation(canon, accepted[canon], *region, 1.0, False, (canon,), producer)
            return MappedLocation(None, None, *region, 0.5, True, ci_matches, producer)
        return None

    def _outside_target(rel_cand: str) -> MappedLocation:
        cleaned = PurePosixPath(rel_cand).as_posix().lstrip("./")
        tagged = {**dict(producer), "outside_target": True, "outside_target_path": cleaned} if cleaned else producer
        return MappedLocation(None, None, *region, 0.0, False, (), tagged)

    if bare_windows_drive:
        matched_prefix = next((p for p in configured_prefixes if raw.startswith(p) or raw.casefold().startswith(p.casefold())), None)
        if matched_prefix is None:
            return MappedLocation(None, None, *region, 0.0, False, (), producer)
        raw = raw[len(matched_prefix):]
    if "uriBaseId" in artifact and not PurePosixPath(raw).is_absolute():
        resolved_path = _based_path(artifact, uri_bases, root=root)
        if resolved_path is None:
            return MappedLocation(None, None, *region, 0.0, False, (), producer)
        for prefix in ("/scratch/workspace/", "/workspace/"):
            if resolved_path.startswith(prefix):
                candidate = PurePosixPath(resolved_path[len(prefix):]).as_posix()
                hit = _resolve_candidate(candidate)
                if hit is not None:
                    return hit
                return _outside_target(candidate)
        for prefix in configured_prefixes:
            if resolved_path.startswith(prefix) or resolved_path.casefold().startswith(prefix.casefold()):
                rel_after = PurePosixPath(resolved_path[len(prefix):]).as_posix()
                rooted_after = (PurePosixPath(root) / rel_after).as_posix()
                for candidate in (rooted_after, rel_after):
                    hit = _resolve_candidate(candidate)
                    if hit is not None:
                        return hit
                return _outside_target(rel_after)
        if artifact.get("uriBaseId") in _CODEQL_SOURCE_ROOT_BASE_IDS and (
            bool(configured_prefixes) or re.match(r"^/[A-Za-z]:(?:/|$)", resolved_path) is not None
        ):
            relative = PurePosixPath(raw).as_posix()
            rooted = (PurePosixPath(root) / relative).as_posix()
            for candidate in (rooted, relative):
                hit = _resolve_candidate(candidate)
                if hit is not None:
                    return hit
            return _outside_target(relative)
        return MappedLocation(None, None, *region, 0.0, False, (), producer)
    if not PurePosixPath(raw).is_absolute():
        # Literal relative source names outrank compatibility workspace aliases.
        relative = PurePosixPath(raw).as_posix()
        rooted = (PurePosixPath(root) / relative).as_posix()
        matches = tuple(sorted({relative, rooted} & accepted.keys()))
        if len(matches) > 1:
            return MappedLocation(None, None, *region, 0.5, True, matches, producer)
        if matches:
            return MappedLocation(matches[0], accepted[matches[0]], *region, 1.0, False, matches, producer)
        for cand in (rooted, relative):
            ci_hit = _resolve_candidate(cand)
            if ci_hit is not None:
                return ci_hit
    while raw.startswith("./"):
        raw = raw[2:]
    for prefix in ("/scratch/workspace/", "scratch/workspace/", "/workspace/", "workspace/",
                   *configured_prefixes):
        if raw.startswith(prefix) or (prefix in configured_prefixes and raw.casefold().startswith(prefix.casefold())):
            raw = raw[len(prefix):]
            break
    while raw.startswith("./"):
        raw = raw[2:]
    if PurePosixPath(raw).is_absolute():
        return MappedLocation(None, None, *region, 0.0, False, (), producer)
    candidates: list[str] = []
    confidence = 0.0
    if raw in accepted:
        candidates, confidence = [raw], 1.0
    else:
        rooted = f"{root.rstrip('/')}/{raw}" if root != "." and not raw.startswith(root.rstrip("/") + "/") else raw
        if rooted in accepted:
            candidates, confidence = [rooted], 1.0
        else:
            ci_hit = _resolve_candidate(rooted) or _resolve_candidate(raw)
            if ci_hit is not None:
                return ci_hit
            if raw and not exact_only:
                raw_cf = raw.casefold()
                candidates = sorted(
                    path for path in accepted
                    if path == raw or path.endswith("/" + raw)
                    or path.casefold() == raw_cf or path.casefold().endswith("/" + raw_cf)
                )
                confidence = 0.8 if len(candidates) == 1 else 0.5 if candidates else 0.0
    exact = candidates[0] if len(candidates) == 1 else None
    final_producer = (
        {**dict(producer), "outside_target": True, "outside_target_path": raw}
        if exact is None and not candidates and raw
        else producer
    )
    return MappedLocation(exact, accepted.get(exact) if exact else None, *region, confidence,
                          len(candidates) > 1, tuple(candidates), final_producer)


def _rules(run: Mapping[str, Any]) -> Mapping[str, Mapping[str, Any]]:
    tool = run.get("tool") if isinstance(run.get("tool"), Mapping) else {}
    drivers = [tool["driver"]] if isinstance(tool.get("driver"), Mapping) else []
    drivers.extend(item for item in tool.get("extensions", ()) if isinstance(item, Mapping))
    values: dict[str, Mapping[str, Any]] = {}
    for driver in drivers:
        for rule in driver.get("rules", ()):
            if isinstance(rule, Mapping) and isinstance(rule.get("id"), str):
                values[str(rule["id"])] = rule
    return values


def _message(value: object, fallback: str) -> str:
    if isinstance(value, Mapping):
        return str(value.get("text") or value.get("markdown") or fallback)[:8192]
    return fallback[:8192]


def _default_level(rule: Mapping[str, Any]) -> str | None:
    """SARIF omits ``result.level`` when the rule's ``defaultConfiguration.level`` applies."""
    configuration = rule.get("defaultConfiguration")
    level = configuration.get("level") if isinstance(configuration, Mapping) else None
    return str(level)[:32] if isinstance(level, str) and level else None


def _security_severity(rule: Mapping[str, Any]) -> str | None:
    """The CodeQL ``security-severity`` CVSS score (a decimal string) carried by the rule."""
    properties = rule.get("properties")
    value = properties.get("security-severity") if isinstance(properties, Mapping) else None
    if isinstance(value, bool) or not isinstance(value, (str, int, float)):
        return None
    return str(value).strip()[:16] or None


def scope_first_party(records: Sequence[Mapping[str, Any]],
                      dispositions: "SourceDispositions") -> tuple[list[Mapping[str, Any]], dict[str, int]]:
    """Keep the normalized results whose primary location is first-party; count the rest (T-5016).

    The CodeQL database still compiles the whole unit, so a first-party result that flows through vendored
    code keeps its flow steps; only results located in a non-first-party file are left out, and each is a
    per-disposition count, never a gap. A result without a resolved location is first-party.
    """
    kept: list[Mapping[str, Any]] = []
    excluded: dict[str, int] = {}
    for record in records:
        location = record.get("location") if isinstance(record.get("location"), Mapping) else None
        resolved_path = str(location.get("path")) if location and location.get("path") else None
        if is_outside_target(location):
            outside_path = str(location["producer_location"].get("outside_target_path") or "") or None
            outside_kind = dispositions.classify(outside_path)
            bucket = outside_kind if outside_kind != FIRST_PARTY else "outside_target"
            excluded[bucket] = excluded.get(bucket, 0) + 1
            continue
        kind = dispositions.classify(resolved_path)
        if kind == FIRST_PARTY:
            kept.append(record)
        else:
            excluded[kind] = excluded.get(kind, 0) + 1
    return kept, dict(sorted(excluded.items()))


def outside_target_gap(records: Sequence[Mapping[str, Any]],
                       dispositions: "SourceDispositions") -> str | None:
    """Name the results that are not published because their file is not an accepted source file."""
    kinds: dict[str, int] = {}
    for record in records:
        location = record.get("location")
        if not is_outside_target(location):
            continue
        path = str(location["producer_location"].get("outside_target_path") or "")
        if dispositions.classify(path or None) != FIRST_PARTY:
            continue
        suffix = PurePosixPath(path).suffix.lower()[:16] or "no extension"
        kinds[suffix] = kinds.get(suffix, 0) + 1
    if not kinds:
        return None
    ordered = sorted(kinds.items(), key=lambda item: (-item[1], item[0]))
    listed = ", ".join(f"{suffix} {count}" for suffix, count in ordered[:10])
    if len(ordered) > 10:
        listed += f", other {sum(count for _suffix, count in ordered[10:])}"
    return (f"outside_target: {sum(kinds.values())} CodeQL results are in files the accepted "
            f"source does not contain and are not published ({listed})")


def normalize_sarif(document: Mapping[str, Any], *, files: Sequence[Mapping[str, Any]],
                    root: str, query_identity: str,
                    result_limit: int,
                    source_prefixes: Sequence[str] = (),
                    catalog: Callable[[], AcceptedSources] | None = None,
                    ) -> tuple[list[dict[str, Any]], list[str]]:
    """Normalize bounded SARIF while retaining partial, ambiguous, and unmapped evidence."""
    sources = AcceptedSources.of(files)
    if document.get("version") != "2.1.0" or not isinstance(document.get("runs"), list):
        raise ValueError("CodeQL SARIF contract is unsupported")
    observations: list[dict[str, Any]] = []
    gaps: list[str] = []
    valid_runs = 0
    for run_index, run in enumerate(document["runs"]):
        if not isinstance(run, Mapping):
            gaps.append(f"SARIF run {run_index} was not an object")
            continue
        rules = _rules(run)
        results = run.get("results", ())
        if not isinstance(results, list):
            gaps.append(f"SARIF run {run_index} results were not a list")
            continue
        valid_runs += 1
        for result_index, result in enumerate(results):
            if len(observations) >= result_limit:
                gaps.append("CodeQL normalized result count reached its configured bound")
                return observations, list(dict.fromkeys(gaps))
            if not isinstance(result, Mapping):
                gaps.append(f"SARIF result {run_index}:{result_index} was not an object")
                continue
            rule_id = str(result.get("ruleId") or "codeql/unknown")[:1024]
            rule = rules.get(rule_id, {})
            locations: list[MappedLocation] = []
            for location in result.get("locations", ()) if isinstance(result.get("locations", ()), list) else ():
                physical = location.get("physicalLocation") if isinstance(location, Mapping) else None
                if isinstance(physical, Mapping):
                    locations.append(map_location(physical, files=sources, root=root,
                                                  uri_bases=run.get("originalUriBaseIds"),
                                                  source_prefixes=source_prefixes, catalog=catalog))
            primary = next((item for item in locations if item.path is not None), locations[0] if locations else None)
            flows: list[dict[str, Any]] = []
            flow_ordinal = 0
            code_flows = result.get("codeFlows", ()) if isinstance(result.get("codeFlows", ()), list) else ()
            for code_flow_index, code_flow in enumerate(code_flows):
                if not isinstance(code_flow, Mapping):
                    continue
                for thread_index, thread_flow in enumerate(code_flow.get("threadFlows", ())):
                    if not isinstance(thread_flow, Mapping):
                        continue
                    for step in thread_flow.get("locations", ()):
                        location = step.get("location") if isinstance(step, Mapping) else None
                        physical = location.get("physicalLocation") if isinstance(location, Mapping) else None
                        if not isinstance(physical, Mapping):
                            gaps.append(f"CodeQL flow step for {run_index}:{result_index} had no physical location")
                            continue
                        flow_ordinal += 1
                        mapped = map_location(physical, files=sources, root=root,
                                              uri_bases=run.get("originalUriBaseIds"),
                                              source_prefixes=source_prefixes, catalog=catalog)
                        flows.append({
                            # code_flow separates alternative SARIF paths for the same result.
                            "ordinal": flow_ordinal, "code_flow": code_flow_index, "thread_flow": thread_index,
                            "message": _message(location.get("message") if isinstance(location, Mapping) else None,
                                                "flow step"),
                            "location": mapped.__dict__ if hasattr(mapped, "__dict__") else {
                                name: getattr(mapped, name) for name in mapped.__slots__
                            },
                            "supporting": True,
                        })
                        if mapped.path is None and not _is_system_header_location(physical, mapped):
                            gaps.append(f"CodeQL flow step for {run_index}:{result_index} was unmapped or ambiguous")
            mapped_locations = [
                item.__dict__ if hasattr(item, "__dict__") else {name: getattr(item, name) for name in item.__slots__}
                for item in locations
            ]
            payload = sanitize_producer_data({
                "producer": "codeql", "query_identity": query_identity, "rule_id": rule_id,
                "rule": rule, "help_uri": rule.get("helpUri"),
                # ``level`` is absent when the rule default applies; the default level and the rule's
                # ``security-severity`` keep the reported severity from collapsing to ``unknown``.
                "producer_level": result.get("level") or _default_level(rule),
                "security_severity": _security_severity(rule),
                "kind": result.get("kind"), "message": _message(result.get("message"), rule_id),
                "partial_fingerprints": result.get("partialFingerprints", {}),
                "properties": result.get("properties", {}), "baseline_state": result.get("baselineState"),
                "suppressions": result.get("suppressions", []), "locations": mapped_locations,
                "flows": flows, "supporting_relations": [item["ordinal"] for item in flows],
                "contradicting_relations": result.get("properties", {}).get("contradictingRelations", [])
                    if isinstance(result.get("properties"), Mapping) else [],
            })
            observations.append({
                "native_id": f"{run_index}:{result_index}", "rule_id": rule_id,
                "message": _message(result.get("message"), rule_id), "payload": payload,
                "location": (mapped_locations[locations.index(primary)] if primary is not None else None),
                "flows": flows,
                "_native_selector": json_selector("runs", run_index, "results", result_index).as_dict(),
            })
            if primary is None or primary.path is None:
                gaps.append(f"CodeQL result {run_index}:{result_index} had no uniquely mapped source location")
    if valid_runs == 0 and not gaps:
        gaps.append("SARIF document contained no runs")
    return observations, list(dict.fromkeys(gaps))
