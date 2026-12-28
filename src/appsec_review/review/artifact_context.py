"""Artifact-local scan and build provenance from accepted indexes, never family-wide coverage."""
from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Iterable, Mapping, Sequence
from pathlib import PurePosixPath
from typing import Any

from appsec_review.retrieval.observations import RECORD_KIND_SUMMARY, scanner_of
from appsec_review.review.lead_families import ARTIFACT_KINDS, Lead
from appsec_review.review.models import IntegrityError
from appsec_review.review.scope import AcceptedScope, PRODUCERS, ScopeGap, sorted_gaps
from appsec_review.review.units import ContextEntry, context_entry

_ARTIFACT_IDENTITY_KEYS = ("path", "workspace_path", "sha256", "build_unit_id")
_HARDENING_PAYLOAD_KEYS = (
    "security_properties", "canary", "has_canary", "pie", "is_pie", "nx", "has_nx",
    "relro", "fortify", "fortify_source", "rpath", "has_rpath", "runpath", "has_runpath",
    "stripped", "static", "is_shared_library",
)
_HARDENING_FLAG_ORDER: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("canary", ("canary", "has_canary")),
    ("pie", ("pie", "is_pie")),
    ("nx", ("nx", "has_nx")),
    ("relro", ("relro",)),
    ("fortify", ("fortify", "fortify_source")),
    ("rpath", ("rpath", "has_rpath")),
    ("runpath", ("runpath", "has_runpath")),
)
_BINARY_ARTIFACT_KINDS = frozenset({"executable", "library", "object_file", "build_artifact"})


def _first_present(mapping: Mapping[str, Any], keys: Sequence[str]) -> Any:
    for key in keys:
        if key in mapping and mapping[key] is not None:
            return mapping[key]
    return None


def _normalize_scalar(value: Any) -> bool | int | float | str | list[str] | None:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value
    if isinstance(value, str):
        cleaned = value.strip()
        return cleaned[:256] if cleaned else ""
    if isinstance(value, Sequence) and not isinstance(value, (bytes, bytearray)):
        items = [str(item).strip()[:256] for item in value[:16] if item is not None and str(item).strip()]
        return items
    return None


def normalize_security_properties(source: Mapping[str, Any] | None) -> dict[str, Any]:
    """Normalize blint / binary hardening properties, preserving ``canary=False`` and sibling flags."""
    if not isinstance(source, Mapping):
        return {}
    raw_props = source.get("security_properties")
    props: dict[str, Any] = {}
    if isinstance(raw_props, Mapping):
        for key, val in raw_props.items():
            if isinstance(key, str):
                norm = _normalize_scalar(val)
                if norm is not None:
                    props[key] = norm
    for short_key, candidates in _HARDENING_FLAG_ORDER:
        val = _first_present(props, candidates)
        if val is None:
            val = _first_present(source, candidates)
        norm = _normalize_scalar(val)
        if norm is not None:
            props[short_key] = norm
    if "canary" in props and "has_canary" not in props and isinstance(props["canary"], bool):
        props["has_canary"] = props["canary"]
    elif "has_canary" in props and "canary" not in props and isinstance(props["has_canary"], bool):
        props["canary"] = props["has_canary"]
    for extra_key in ("stripped", "static", "w_xor_x", "is_signed"):
        if extra_key not in props:
            norm = _normalize_scalar(source.get(extra_key))
            if norm is not None:
                props[extra_key] = norm
    return props


def format_hardening_flags(props: Mapping[str, Any] | None) -> list[str]:
    """Render deterministic ``key=value`` hardening tokens for ``neighborhood.build.hardening`` and views."""
    if not isinstance(props, Mapping) or not props:
        return []
    tokens: list[str] = []
    for short_key, candidates in _HARDENING_FLAG_ORDER:
        val = _first_present(props, (short_key, *candidates))
        if val is None:
            continue
        if isinstance(val, bool):
            if short_key in {"rpath", "runpath"} and val is False:
                continue
            tokens.append(f"{short_key}={'true' if val else 'false'}")
        elif isinstance(val, (int, float)):
            tokens.append(f"{short_key}={val}")
        elif isinstance(val, str):
            cleaned = val.strip()
            if not cleaned:
                continue
            tokens.append(f"{short_key}={cleaned[:120]}")
        elif isinstance(val, Sequence) and not isinstance(val, (bytes, bytearray)):
            joined = ",".join(str(item).strip() for item in val if str(item).strip())
            if joined:
                tokens.append(f"{short_key}={joined[:120]}")
    return tokens


def _match_analyzed_entry(
    analyzed: Sequence[Any],
    *,
    name: str | None,
    workspace_path: str | None,
    path: str | None,
) -> Mapping[str, Any] | None:
    mappings = [item for item in analyzed if isinstance(item, Mapping)]
    if not mappings:
        return None
    if len(mappings) == 1:
        return mappings[0]
    basenames = {
        PurePosixPath(str(candidate).replace("\\", "/")).name.lower()
        for candidate in (name, workspace_path, path)
        if isinstance(candidate, str) and candidate.strip()
    }
    basenames.discard("")
    for item in mappings:
        fpath = item.get("file_path")
        if isinstance(fpath, str) and PurePosixPath(fpath.replace("\\", "/")).name.lower() in basenames:
            return item
        rep = item.get("report")
        if isinstance(rep, str) and rep.lower().endswith("-metadata.json"):
            stem = rep[:-len("-metadata.json")].lower()
            if stem in basenames:
                return item
    return None


def extract_scan_security_properties(
    scans: Iterable[Mapping[str, Any]],
    *,
    entity_payload: Mapping[str, Any] | None = None,
    name: str | None = None,
    workspace_path: str | None = None,
    path: str | None = None,
) -> dict[str, Any]:
    merged = normalize_security_properties(entity_payload)
    for scan in scans:
        scan_payload = scan.get("payload") if isinstance(scan, Mapping) else None
        if not isinstance(scan_payload, Mapping):
            continue
        direct = normalize_security_properties(scan_payload)
        for k, v in direct.items():
            merged.setdefault(k, v)
        obs = scan_payload.get("observation")
        if isinstance(obs, Mapping):
            obs_direct = normalize_security_properties(obs)
            for k, v in obs_direct.items():
                merged.setdefault(k, v)
            analyzed = obs.get("analyzed")
            if isinstance(analyzed, Sequence) and not isinstance(analyzed, (str, bytes, bytearray)):
                matched = _match_analyzed_entry(
                    analyzed, name=name, workspace_path=workspace_path, path=path
                )
                if matched is not None:
                    analyzed_props = normalize_security_properties(matched)
                    for k, v in analyzed_props.items():
                        merged.setdefault(k, v)
    return merged


class _RepeatedGaps:
    """The gaps of one artifact's build and link records: one gap per kind, with the number of records it holds for."""

    def __init__(self, identity: str, records: int):
        self.identity, self.records = identity, records
        self.counts: Counter[tuple[str, str]] = Counter()
        self.texts: dict[tuple[str, str], tuple[str, str]] = {}

    def add(self, state: str, kind: str, text: str | None = None, repeated: str | None = None) -> None:
        """Count one record. ``text`` is the gap when it stays the only one, ``repeated`` what several are called."""
        self.texts.setdefault((state, kind), (text or kind, repeated or kind))
        self.counts[state, kind] += 1

    def gaps(self) -> list[ScopeGap]:
        found = []
        for (state, kind), count in self.counts.items():
            text, repeated = self.texts[state, kind]
            found.append(ScopeGap("artifact_provenance", self.identity, state, text if count == 1 else
                                  f"{repeated} ({count} of {self.records} related build/link records)"))
        return found


class ArtifactContext:
    def __init__(self, scope: AcceptedScope):
        self.entities: dict[str, Mapping[str, Any]] = {}
        self.relations: dict[str, list[Mapping[str, Any]]] = defaultdict(list)
        self.scans: dict[str, list[Mapping[str, Any]]] = defaultdict(list)
        self.commands: dict[str, list[Mapping[str, Any]]] = defaultdict(list)
        self.security_properties: dict[str, dict[str, Any]] = {}
        self.hardening_by_artifact: dict[str, tuple[str, ...]] = {}
        self.artifacts_by_build_unit: dict[str, list[str]] = defaultdict(list)
        shards = scope.select(lambda shard: shard["name"] in {"artifacts", "build"}
                              or PRODUCERS["artifact_scanner"](shard))
        summaries: dict[str, Mapping[str, Any]] = {}
        seen_scans: dict[str, set[str]] = defaultdict(set)
        for row in scope.store.entities(shards):
            if row["kind"] in ARTIFACT_KINDS or row["kind"] == "build_action":
                previous = self.entities.get(row["identity"])
                if previous is None:
                    self.entities[row["identity"]] = row
                else:
                    payload = dict(previous["payload"])
                    for key in _ARTIFACT_IDENTITY_KEYS:
                        value = row["payload"].get(key)
                        if value is not None:
                            if payload.get(key) not in (None, value):
                                raise IntegrityError(f"accepted artifact identity has conflicting {key}: "
                                                     f"{row['identity']}")
                            payload[key] = value
                    for key in _HARDENING_PAYLOAD_KEYS:
                        if payload.get(key) is None and row["payload"].get(key) is not None:
                            payload[key] = row["payload"][key]
                    self.entities[row["identity"]] = {**previous, "payload": payload}
            payload = row["payload"]
            if payload.get("record_kind") == RECORD_KIND_SUMMARY:
                summaries[row["identity"]] = row
        for relation in scope.store.relations(shards, kinds=("OBSERVED_AT", "GENERATED_FROM", "LINKS_INTO")):
            if relation["kind"] == "OBSERVED_AT":
                summary = summaries.get(relation["source_id"])
                if summary is not None and relation["exact"]:
                    target_id = relation["target_id"]
                    if summary["identity"] not in seen_scans[target_id]:
                        seen_scans[target_id].add(summary["identity"])
                        self.scans[target_id].append(summary)
            elif relation["kind"] == "GENERATED_FROM":
                self.relations[relation["source_id"]].append(relation)
            else:
                for subject in {relation["source_id"], relation["target_id"]}:
                    self.relations[subject].append(relation)
        for summary_id, summary in sorted(summaries.items()):
            sp = summary.get("payload") if isinstance(summary.get("payload"), Mapping) else {}
            art_meta = sp.get("artifact") if isinstance(sp.get("artifact"), Mapping) else {}
            canonical = art_meta.get("canonical_identity") or sp.get("subject_artifact")
            if isinstance(canonical, str) and canonical in self.entities and summary_id not in seen_scans[canonical]:
                seen_scans[canonical].add(summary_id)
                self.scans[canonical].append(summary)
        facts = scope.select(lambda shard: shard["name"] == "precomputed"
                             and (shard.get("producer") or {}).get("query_set") == "build_provenance")
        for row in scope.store.entities(facts, kinds=("precomputed_fact",)):
            payload = row["payload"]
            result = payload.get("result") or {}
            if payload.get("fact_type") == "build_action" and isinstance(result.get("build_action_id"), str):
                self.commands[result["build_action_id"]].append(row)
        for identity in sorted(self.entities):
            row = self.entities[identity]
            if row["kind"] == "build_action" or row["kind"] == "evidence_artifact":
                continue
            payload = row["payload"] if isinstance(row["payload"], Mapping) else {}
            unit_id = payload.get("build_unit_id")
            if isinstance(unit_id, str) and unit_id and row["kind"] in _BINARY_ARTIFACT_KINDS:
                self.artifacts_by_build_unit[unit_id].append(identity)
            props = extract_scan_security_properties(
                self.scans.get(identity, ()),
                entity_payload=payload,
                name=row.get("name"),
                workspace_path=payload.get("workspace_path"),
                path=payload.get("path"),
            )
            if props:
                self.security_properties[identity] = props
                flags = format_hardening_flags(props)
                if flags:
                    self.hardening_by_artifact[identity] = tuple(flags)

    def hardening_for(
        self,
        *,
        artifact_ids: Iterable[str] = (),
        build_unit_id: str | None = None,
    ) -> list[str]:
        """Return deterministic binary hardening tokens for explicit artifacts or their ``build_unit_id``."""
        candidates = [aid for aid in sorted(set(artifact_ids)) if aid in self.hardening_by_artifact]
        if not candidates and isinstance(build_unit_id, str) and build_unit_id:
            candidates = [
                aid for aid in self.artifacts_by_build_unit.get(build_unit_id, ())
                if aid in self.hardening_by_artifact
            ]
        if not candidates:
            return []
        by_key: dict[str, set[str]] = defaultdict(set)
        per_binary: dict[str, list[tuple[str, str]]] = defaultdict(list)
        for aid in candidates:
            art_name = str(self.entities.get(aid, {}).get("name") or aid[-8:])
            for tok in self.hardening_by_artifact.get(aid, ()):
                key = tok.split("=", 1)[0]
                by_key[key].add(tok)
                per_binary[key].append((art_name, tok))
        out: list[str] = []
        for short_key, _ in _HARDENING_FLAG_ORDER:
            distinct = sorted(by_key.get(short_key, ()))
            if not distinct:
                continue
            if len(distinct) == 1:
                out.append(distinct[0])
            else:
                for art_name, tok in sorted(per_binary[short_key]):
                    out.append(f"{art_name}:{tok}")
        return out

    def security_properties_for(
        self,
        *,
        artifact_ids: Iterable[str] = (),
        build_unit_id: str | None = None,
    ) -> dict[str, dict[str, Any]]:
        candidates = [aid for aid in sorted(set(artifact_ids)) if aid in self.security_properties]
        if not candidates and isinstance(build_unit_id, str) and build_unit_id:
            candidates = [
                aid for aid in self.artifacts_by_build_unit.get(build_unit_id, ())
                if aid in self.security_properties
            ]
        return {aid: dict(self.security_properties[aid]) for aid in candidates}

    def for_lead(self, lead: Lead, *, limit: int
                 ) -> tuple[list[dict[str, Any]], list[ContextEntry], tuple[ScopeGap, ...]]:
        records, entries, gaps = [], [], []
        for identity, role in lead.related:
            if role != "artifact" or identity not in self.entities:
                continue
            row = self.entities[identity]
            if row["kind"] == "evidence_artifact":
                continue
            payload = row["payload"]
            record: dict[str, Any] = {
                "identity": identity, "name": row["name"],
                "path": payload.get("path"), "workspace_path": payload.get("workspace_path"),
                "sha256": payload.get("sha256"), "build_unit_id": payload.get("build_unit_id"),
                "provenance": [], "provenance_omitted": 0,
            }
            props = self.security_properties.get(identity)
            if props:
                record["security_properties"] = dict(props)
                record["hardening"] = list(self.hardening_by_artifact.get(identity, ()))
            entries.append(context_entry(identity, "artifact"))
            # A scan's own gaps qualify only this artifact and this scanner, not its siblings.
            for scan in self.scans.get(identity, ()):
                scan_payload = scan["payload"]
                for gap in scan_payload.get("gaps", ()):
                    if isinstance(gap, str) and gap:
                        gaps.append(ScopeGap(scanner_of(scan_payload), identity, "partial", gap))
            relations = {(r["kind"], r["source_id"], r["target_id"], r["exact"], r["confidence"],
                          r["ambiguity"] or ""): r for r in self.relations.get(identity, ())}
            record["provenance_omitted"] = max(0, len(relations) - limit)
            if record["provenance_omitted"]:
                gaps.append(ScopeGap("artifact_provenance", identity, "truncated",
                                     f"{record['provenance_omitted']} related build/link records omitted; the context "
                                     "entries name what they connect (roles build and artifact)"))
            repeated = _RepeatedGaps(identity, len(relations))
            for position, key in enumerate(sorted(relations)):
                relation = relations[key]
                other_id = (relation["target_id"] if relation["source_id"] == identity
                            else relation["source_id"])
                other = self.entities.get(other_id)
                if other is None:
                    repeated.add("unavailable", f"accepted {relation['kind']} endpoint is unavailable",
                                 f"accepted {relation['kind']} endpoint {other_id} is unavailable",
                                 f"accepted {relation['kind']} endpoints are unavailable, the first is {other_id}")
                    continue
                entries.append(context_entry(other_id, "build" if other["kind"] == "build_action" else "artifact"))
                other_payload = other["payload"]
                facts = sorted(self.commands.get(other_id, ()), key=lambda fact: fact["identity"])
                commands, reasons = [], set()
                for fact in facts:
                    entries.append(context_entry(fact["identity"], "build"))
                    result = fact["payload"]["result"]
                    reasons.update(reason for reason in (*fact["payload"].get("gaps", ()), *result.get("gaps", ()))
                                   if isinstance(reason, str) and reason)
                    # Only indexed safe command tokens, never raw argv or environment values.
                    for command in result.get("command_facts", ()):
                        tokens = command.get("ordered_tokens", ())
                        text = " ".join(str(token.get("safe_value", "<redacted>")) for token in tokens)
                        commands.append({"ref": fact["identity"], "text": text[:1024],
                                         "truncated": len(text) > 1024})
                for reason in sorted(reasons):
                    repeated.add("partial", reason)
                if len(commands) > limit or any(command["truncated"] for command in commands):
                    bounded = f"build command context bounded to {limit} commands of 1024 characters"
                    complete = "expand with a command's ref returns all of them"
                    repeated.add("truncated", bounded,
                                 f"{bounded}; {max(0, len(commands) - limit)} commands omitted; {complete}",
                                 f"{bounded}; {complete}")
                if position < limit:
                    record["provenance"].append({
                        "relation": relation["kind"], "source_id": relation["source_id"],
                        "target_id": relation["target_id"], "exact": bool(relation["exact"]),
                        "confidence": relation["confidence"], "ambiguity": relation["ambiguity"],
                        "name": other["name"], "workspace_path": other_payload.get("workspace_path"),
                        "tool": other_payload.get("tool"), "working_directory": other_payload.get("working_directory"),
                        "argv_sha256": other_payload.get("argv_sha256"), "commands": commands[:limit],
                    })
                if not relation["exact"]:
                    repeated.add("ambiguous", relation["ambiguity"] or f"{relation['kind']} mapping is not exact")
                if other["kind"] == "build_action" and not commands:
                    repeated.add("unavailable", "safe command tokens unavailable for accepted build actions",
                                 f"safe command tokens unavailable for accepted build action {other_id}",
                                 "safe command tokens unavailable for accepted build actions; the context entries with "
                                 "role build name them")
            gaps.extend(repeated.gaps())
            if not any(r["kind"] == "GENERATED_FROM" for r in relations.values()):
                gaps.append(ScopeGap("artifact_provenance", identity, "unavailable",
                                     "no accepted producing-action relation; build command is unknown"))
            if not any(r["kind"] == "LINKS_INTO" and r["source_id"] == identity for r in relations.values()):
                gaps.append(ScopeGap("artifact_provenance", identity, "unavailable",
                                     "no accepted outgoing link-use relation; absence does not prove unused"))
            records.append(record)
        return records, entries, sorted_gaps(gaps)
