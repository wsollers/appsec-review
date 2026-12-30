"""Complete, traceable scanner-lead menus over accepted observation shards.

Every accepted source-SAST observation becomes one ``lead`` fact. High/Critical leads, including
suppressed and duplicate leads, are listed in a per-component ``menu`` partition; unknown native
severity has its own menu. The membership audit fails the job if an accepted High/Critical
observation is missing from its menu, so deduplication, suppression or a partition bound can never
make a lead disappear. Scanner severity orders attention only; it is never adjudicated severity.
"""

from __future__ import annotations

from collections import Counter, defaultdict
import json
from pathlib import Path
from typing import TYPE_CHECKING, Any, Callable, Mapping

from appsec_review.review.dispositions import (
    FIRST_PARTY, IN_SCOPE_DISPOSITIONS, UNDECIDED, SourceDispositions,
)
from appsec_review.retrieval.observations import (
    SEVERITY_ORDER, SEVERITY_RULE, classify, normalize_reported_severity, rule_of, scanner_of,
)

from appsec_review.indexing.bytecode_origin import UNLOCATED, Origin
from appsec_review.indexing.products_base import AcceptedShards, Fact, Product
from appsec_review.storage.whole_file import read_file_bytes

if TYPE_CHECKING:
    from appsec_review.indexing.component_owners import OwnerLookup


# scanner-correlation/2: membership follows the observation CLASS, so shellcheck (``shell_lint``) and psalm
# (``source_sast``) joined once their parsers emitted true categories (/1 saw their generic ``static_analysis``
# category as class ``other``); a scanner whose inline suppression directive the syntax facts do not track now
# reports suppression state ``unknown`` instead of an unfounded ``not_suppressed``.
# scanner-correlation/3: a first-party lead belongs to the component that security tagging decided for its file.
# scanner-correlation/4: a lead without a source path is no longer first-party by default. Its class and archive
# decide its disposition, or it is ``undecided``: in review, and counted apart from first-party leads.
RULE_VERSION = "appsec-review/scanner-correlation/4"
SUPPRESSION_RULE = "appsec-review/inline-suppression-match/1"
DUPLICATE_RULE = "appsec-review/same-location-lead-correlation/1"
# Scanners that run the same rule pack: the same rule at the same exact line is one lead with two
# members, not two independent leads. Both members stay; one is the canonical lead.
SHARED_RULE_PACK_FAMILIES = {"tool-semgrep": "semgrep-rule-pack", "tool-opengrep": "semgrep-rule-pack"}
METHOD_SAME_CWE = "same-location-same-cwe"
METHOD_SAME_RULE = "same-location-same-rule"
METHOD_SHARED_PACK = "same-location-same-rule-shared-pack"
MENU_KINDS = ("high_critical", "unknown")
UNASSIGNED = "unassigned"
# Suppression directives name tools; map them to the observation scanners they silence.
_SUPPRESSION_TOOLS = {
    "semgrep": {"tool-semgrep", "tool-opengrep"}, "gosec": {"tool-gosec"}, "codeql": {"codeql"},
    "flawfinder": {"tool-flawfinder"}, "cppcheck": {"tool-cppcheck"}, "phpcs": {"tool-phpcs"},
    "psalm": {"tool-psalm"}, "phpstan": {"tool-phpstan"}, "sonar": set(),
    "clang-tidy": {"tool-clang-tidy", "tool-clang-static-analysis"},
}
# Scanners whose suppression directives the accepted syntax facts record; any other scanner's suppression state
# is unknown (for example shellcheck's ``# shellcheck disable=`` is not a tracked directive).
SUPPRESSION_TRACKED_SCANNERS = frozenset().union(*_SUPPRESSION_TOOLS.values())


def read_scanner_output(run_root: Path, handoff: Mapping[str, Any], output_kind: str,
                        reference: Mapping[str, Any]) -> Mapping[str, Any]:
    """Read a domain artifact published by ``job_evidence_collection``."""
    del output_kind
    from appsec_review.storage import file_sha256
    from appsec_review.storage.shared import safe_path

    if not any(item["path"] == reference.get("path") and item["sha256"] == reference.get("sha256")
               for item in handoff.get("artifacts", ())):
        raise ValueError("scanner domain artifact is not bound to its accepted handoff")
    path = safe_path(run_root, str(reference["path"]))
    if not path.is_file() or file_sha256(path) != reference.get("sha256"):
        raise ValueError("scanner domain artifact integrity mismatch")
    document = json.loads(path.read_bytes())
    target_snap = handoff.get("target_snapshot")
    if target_snap is not None and document.get("target_fingerprint") != target_snap:
        raise ValueError("scanner domain artifact target identity mismatch")
    return document


def scanner_handoff_payload(run_root: Path, handoff: Mapping[str, Any]) -> Mapping[str, Any] | None:
    from appsec_review.jobs.artifacts import STATIC_TOOL_EVIDENCE
    from appsec_review.runtime.artifacts import resolve_artifact_inputs

    resolved = resolve_artifact_inputs(run_root, STATIC_TOOL_EVIDENCE)
    for item in resolved:
        if item.path.is_file() and item.path.suffix == ".json":
            document = json.loads(read_file_bytes(item.path))
            if isinstance(document, Mapping) and document.get("schema") == "appsec-review/evidence-collection-handoff/1":
                return document
    outputs = handoff.get("outputs") or {}
    output = outputs.get("evidence_publication.publish_handoff") or outputs.get("publish_evidence.publish_handoff") or {}
    reference = output.get("artifact")
    if not isinstance(reference, Mapping):
        return None
    document = read_scanner_output(run_root, handoff, "static_tool_evidence", reference)
    if document.get("schema") != "appsec-review/evidence-collection-handoff/1":
        raise ValueError("scanner domain handoff schema mismatch")
    return document


class LeadAuditError(ValueError):
    """An accepted High/Critical observation is not accounted for in a lead menu."""


def _suppressed_lines(suppression: Mapping[str, Any]) -> tuple[int, int] | None:
    start = int(suppression.get("start_line") or 0)
    scope = suppression.get("scope")
    if start < 1:
        return None
    if scope == "line":
        return start, start
    if scope == "next_line":
        return start + 1, start + 1
    if scope == "file":
        return 1, 1 << 30
    return None


def _match_suppressions(lead: Mapping[str, Any], by_path: Mapping[str, list[Mapping[str, Any]]]) -> tuple[str, list[str]]:
    path = lead["location"].get("source_path")
    if path is None or lead["scanner"] not in SUPPRESSION_TRACKED_SCANNERS:
        return "unknown", []
    matched = []
    possible = False
    for item in by_path.get(path, ()):
        scanners = _SUPPRESSION_TOOLS.get(str(item.get("tool")))
        if not scanners or lead["scanner"] not in scanners:
            continue
        lines = _suppressed_lines(item)
        if lines is None:
            possible = True
            continue
        if lines[0] <= int(lead["location"]["start_line"]) <= lines[1]:
            matched.append(str(item.get("signal_id")))
    if matched:
        return "suppressed", sorted(matched)
    return ("possibly_suppressed" if possible else "not_suppressed"), []


def build_scanner_correlation(shards: AcceptedShards, syntax: Mapping[str, Any] | None,
                              dispositions: list[Mapping[str, Any]], settings: Mapping[str, Any],
                              rule_version: str = RULE_VERSION, *, scanner_gaps: tuple[str, ...] = (),
                              source_dispositions: SourceDispositions | Mapping[str, Any] | None = None,
                              component_owners: OwnerLookup | None = None,
                              origins: Callable[[Mapping[str, Mapping[str, Any]]], Mapping[str, Origin]] | None = None,
                              ) -> Product:
    """Without ``component_owners`` a lead keeps the component that its producer or the syntax facts name.

    ``origins`` decides, per observation identity, where leads without a source path come from; without it they
    are ``undecided``.
    """
    resolved_dispositions = (
        source_dispositions
        if isinstance(source_dispositions, SourceDispositions)
        else SourceDispositions.from_mapping(
            source_dispositions if source_dispositions is not None else settings.get("source_dispositions")
        )
    )
    product = Product("scanner_correlation", rule_version, complete_or_fail=True)
    for gap in scanner_gaps:
        product.partial(gap)
    observation_shards = [
        shard for shard in shards.select("observations")
        if not str(shard.get("shard_id", "")).startswith("ci_")
        and str(shard.get("shard_id", "")) != "threat-model-stride"
        and str((shard.get("producer") or {}).get("job") or "") != "job_threat_model_generation"
    ]
    if not observation_shards:
        observation_shards = [
            shard for shard in shards.select("observations")
            if str(shard.get("shard_id", "")) != "threat-model-stride"
            and str((shard.get("producer") or {}).get("job") or "") != "job_threat_model_generation"
        ]
    product.use(observation_shards)
    priority_shards = shards.select("priority")
    product.use(priority_shards)
    if not observation_shards:
        return product.unavailable("no accepted observation shard: scanner leads are unavailable, not clean")
    for item in shards.coverage(observation_shards):
        if item["status"] != "complete":
            product.partial(f"observations/{item['shard_id']}: {item['area']}: {item['status']}: {item['gap']}")
    for item in dispositions:
        if item.get("terminal_status") not in {"SUCCEEDED", None}:
            product.partial(f"scanner {item.get('tool_id')}: {item.get('terminal_status')}")
    files = (syntax or {}).get("files", {})
    if syntax is None:
        product.partial("inline suppression state unknown: accepted prioritization syntax facts are unavailable")
    suppressions: dict[str, list[Mapping[str, Any]]] = defaultdict(list)
    for path, record in files.items():
        suppressions[path].extend(record.get("suppressions", ()))
        if int(record.get("suppression_count", 0)) > len(record.get("suppressions", ())):
            product.partial(f"suppression list truncated for {path}")
    flows: dict[tuple[str, str, int], list[str]] = defaultdict(list)
    for row in shards.entities(priority_shards, ("review_signal",)):
        if row.payload.get("category") == "semantic_path" and isinstance(row.payload.get("sink"), Mapping):
            sink = row.payload["sink"]
            flows[(str(row.payload.get("rule_id")), str(sink.get("path")), int(sink.get("start_line", 0)))].append(
                row.identity)

    leads: list[dict[str, Any]] = []
    other_counts: dict[str, int] = defaultdict(int)
    rows = []
    for row in shards.entities(observation_shards, ("tool_observation",)):
        observation_class = classify(row.payload)
        if observation_class == "source_sast":
            rows.append(row)
        else:
            other_counts[observation_class] += 1
    unlocated = {row.identity: row.payload for row in rows if row.location is None}
    origin_of = origins(unlocated) if origins is not None and unlocated else {}
    for row in rows:
        payload = row.payload
        severity = normalize_reported_severity(payload)
        location: dict[str, Any] = {"exact": False, "mapping_method": "unresolved"}
        if row.location is not None:
            location = {"exact": not bool(row.location["ambiguous"]),
                        "mapping_method": str(row.location["mapping_method"]),
                        "source_path": row.location["path"], "file_sha256": row.location["file_sha256"],
                        "start_line": int(row.location["start_line"]), "end_line": int(row.location["end_line"])}
        mapping = payload.get("rule_mapping") if isinstance(payload.get("rule_mapping"), Mapping) else {}
        cwes = sorted({str(value) for key, value in mapping.items() if "cwe" in key.lower() and isinstance(value, str)} |
                      {str(entry) for key, value in mapping.items() if "cwe" in key.lower() and isinstance(value, list)
                       for entry in value})
        path = location.get("source_path")
        origin = None if isinstance(path, str) else origin_of.get(row.identity, UNLOCATED)
        source_disposition = resolved_dispositions.classify(path) if origin is None else origin.disposition
        in_review_scope = source_disposition in IN_SCOPE_DISPOSITIONS
        owners, basis = component_owners(path) if component_owners is not None and path else ((), "")
        if owners:
            raw_component = owners[0]
        else:
            raw_component = payload.get("component") or (files.get(path, {}).get("component_id") if path else None)
            basis = "producer" if raw_component else UNASSIGNED
        component_id = str(raw_component or UNASSIGNED) if in_review_scope else f"disposition:{source_disposition}"
        lead = {
            "observation_id": row.identity, "scanner": scanner_of(payload), "rule_id": rule_of(payload),
            "category": str(payload.get("category") or "source_sast"), "native_severity": severity["native"],
            "producer_normalized_severity": payload.get("severity"),
            "normalized_reported_severity": severity["value"], "severity_rule": SEVERITY_RULE,
            "severity_basis": severity["basis"], "cwe": cwes, "flow_ids": [], "location": location,
            "component_id": component_id, "component_basis": basis, "source_disposition": source_disposition,
            "in_review_scope": in_review_scope, "shard_id": row.shard_id,
            "shard_sha256": row.shard_sha256, "language": payload.get("language") or (
                files.get(path, {}).get("language") if path else None),
        }
        if origin is not None:
            lead["origin"] = origin.record()
        if len(owners) > 1:
            lead["component_ids"] = list(owners)
        if not in_review_scope and raw_component is not None:
            lead["catalog_component_id"] = str(raw_component)
        if path is not None:
            lead["flow_ids"] = sorted(flows.get((lead["rule_id"], path, int(location["start_line"])), ()))
        status, matched = (_match_suppressions(lead, suppressions) if syntax is not None else ("unknown", []))
        lead["suppression_status"] = status
        lead["suppressed"] = status == "suppressed"
        lead["suppression_ids"] = matched
        lead["suppression_rule"] = SUPPRESSION_RULE
        lead["_row"] = row
        leads.append(lead)

    def severe_of(found: list[dict[str, Any]]) -> int:
        return sum(lead["normalized_reported_severity"] in {"critical", "high"} for lead in found)

    first_party = [lead for lead in leads if lead["source_disposition"] == FIRST_PARTY]
    undecided = [lead for lead in leads if lead["source_disposition"] == UNDECIDED]
    if undecided:
        product.partial(f"origin undecided: {len(undecided)} scanner lead(s) without a source path, "
                        f"{severe_of(undecided)} of them high or critical, may be project or library code; "
                        "they stay in review")
    unowned = [lead for lead in first_party if lead["component_id"] == UNASSIGNED]
    if unowned:
        product.partial(f"unassigned component: {len(unowned)} first-party scanner lead(s), {severe_of(unowned)} of "
                        "them high or critical, have no component owner")

    # Duplicate correlation keeps every member; only the canonical lead lacks ``duplicate_of``.
    groups: dict[tuple[Any, ...], list[dict[str, Any]]] = defaultdict(list)
    for lead in leads:
        location = lead["location"]
        if "source_path" not in location:
            continue
        if lead["cwe"]:
            groups[("cwe", location["source_path"], location["start_line"], tuple(lead["cwe"]))].append(lead)
        else:
            family = SHARED_RULE_PACK_FAMILIES.get(lead["scanner"], lead["scanner"])
            groups[("rule", location["source_path"], location["start_line"], family, lead["rule_id"])].append(lead)
    for key, members in sorted(groups.items(), key=lambda pair: repr(pair[0])):
        ordered = sorted(members, key=lambda item: (SEVERITY_ORDER[item["normalized_reported_severity"]],
                                                    item["observation_id"]))
        scanners = sorted({item["scanner"] for item in ordered})
        method = (METHOD_SAME_CWE if key[0] == "cwe" else
                  METHOD_SHARED_PACK if len(scanners) > 1 else METHOD_SAME_RULE)
        canonical = ordered[0]
        canonical["duplicate_of"] = None
        for member in ordered[1:]:
            member["duplicate_of"] = canonical["observation_id"]
            member["duplicate_method"] = method
        if len(members) > 1:
            product.facts.append(Fact(
                "correlation", canonical["observation_id"],
                {"canonical_observation_id": canonical["observation_id"],
                 "member_observation_ids": [item["observation_id"] for item in ordered],
                 "scanners": scanners,
                 "method": method,
                 "duplicate_rule": DUPLICATE_RULE},
                "independent observations at the same exact source line", canonical["observation_id"],
                canonical["location"].get("source_path"), tuple(item["observation_id"] for item in ordered)))
    for lead in leads:
        lead.setdefault("duplicate_of", None)

    for lead in leads:
        row = lead.pop("_row")
        product.facts.append(Fact(
            "lead", row.identity, lead, "accepted source-SAST observation; scanner severity orders review only",
            row.identity, lead["location"].get("source_path"), (row.identity,),
            "complete" if lead["location"]["exact"] else "partial", row.source_location(shards.snapshot),
            f"lead {lead['normalized_reported_severity']} {lead['scanner']} {lead['rule_id']} "
            f"{lead['suppression_status']} {'duplicate' if lead['duplicate_of'] else 'canonical'}"))

    partition_size = int(settings["menu_partition_size"])
    expected: dict[str, set[str]] = {kind: set() for kind in MENU_KINDS}
    by_menu: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for lead in leads:
        severity = lead["normalized_reported_severity"]
        kind = "high_critical" if severity in {"critical", "high"} else "unknown" if severity == "unknown" else None
        if kind is not None:
            expected[kind].add(lead["observation_id"])
            by_menu[(kind, lead["component_id"])].append(lead)
    listed: dict[str, set[str]] = {kind: set() for kind in MENU_KINDS}
    for (kind, component), members in sorted(by_menu.items()):
        ordered = sorted(members, key=lambda item: (SEVERITY_ORDER[item["normalized_reported_severity"]],
                                                    item["observation_id"]))
        partitions = [ordered[offset:offset + partition_size] for offset in range(0, len(ordered), partition_size)]
        for number, chunk in enumerate(partitions):
            listed[kind].update(item["observation_id"] for item in chunk)
            dispositions_here = {item["source_disposition"] for item in chunk}
            menu_disposition = FIRST_PARTY if FIRST_PARTY in dispositions_here else sorted(dispositions_here)[0]
            product.facts.append(Fact(
                "menu", f"{kind}:{component}:{number:05d}",
                {"menu": kind, "component_id": component, "source_disposition": menu_disposition,
                 "in_review_scope": menu_disposition in IN_SCOPE_DISPOSITIONS,
                 "undecided_member_count": sum(item["source_disposition"] == UNDECIDED for item in chunk),
                 "partition": number, "partition_count": len(partitions),
                 "next_partition": f"{kind}:{component}:{number + 1:05d}" if number + 1 < len(partitions) else None,
                 "member_count": len(chunk), "menu_total": len(ordered),
                 "members": [{key: item[key] for key in (
                     "observation_id", "scanner", "rule_id", "normalized_reported_severity", "native_severity",
                     "suppressed", "suppression_status", "duplicate_of", "source_disposition")} for item in chunk]},
                "complete per-component lead menu; partitioned, never truncated",
                None, None, tuple(item["observation_id"] for item in chunk)))
    missing = {kind: sorted(expected[kind] - listed[kind]) for kind in MENU_KINDS}
    accepted_sast = len(leads)
    counts = {"source_sast_observations": accepted_sast, "lead_facts": accepted_sast,
              "first_party_lead_facts": len(first_party),
              "undecided_lead_facts": len(undecided),
              "high_critical": len(expected["high_critical"]),
              "first_party_high_critical": severe_of(first_party),
              "undecided_high_critical": severe_of(undecided),
              "unknown_severity": len(expected["unknown"]),
              "high_critical_suppressed": sum(1 for lead in leads if lead["observation_id"] in expected["high_critical"]
                                              and lead["suppressed"]),
              "high_critical_duplicates": sum(1 for lead in leads if lead["observation_id"] in expected["high_critical"]
                                              and lead["duplicate_of"]),
              **{f"component_basis:{name}": value for name, value in sorted(
                  Counter(lead["component_basis"] for lead in first_party).items())},
              **{f"lead_origin:{name}": value for name, value in sorted(
                  Counter(lead["origin"]["basis"] for lead in leads if "origin" in lead).items())},
              "first_party_shared_owner_leads": sum(1 for lead in first_party if "component_ids" in lead),
              **{f"other_{name}": value for name, value in sorted(other_counts.items())}}
    for lead in leads:
        key = f"lead_language:{str(lead.get('language') or 'unknown').lower()}"
        counts[key] = counts.get(key, 0) + 1
        disp_key = f"lead_disposition:{lead['source_disposition']}"
        counts[disp_key] = counts.get(disp_key, 0) + 1
    product.counts = counts
    product.facts.append(Fact(
        "audit", "lead-membership",
        {"counts": counts, "missing_from_menu": missing, "status": "passed" if not any(missing.values()) else "failed",
         "audit_rule": RULE_VERSION},
        "membership audit of accepted source-SAST observations against lead menus"))
    if any(missing.values()):
        raise LeadAuditError(f"accepted High/Critical or unknown-severity leads missing from menus: {missing}")
    return product
