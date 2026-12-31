"""Batch-level request assembly for the OWASP inference seam.

Run 2026-11-17-0003 (D-owasp_control_assessment-1) dispatched no control: every batch request
inlined the component context, the evidence excerpts and the proof procedure once per row, so each
package set was 6 to 33 times ``max_input_tokens`` and ``investigate`` stopped before the first call.

This module builds what the worker reads from a batch's finding packages: every evidence record,
component context block and proof procedure appears once per request and rows reference them by
identity. When the request still exceeds the budget it splits the batch down to one row, and a single
row that does not fit is trimmed tier by tier with a named gap that states the estimate and the limit.
Source cited by a supported question is never trimmed: a question whose own source does not fit is not
sent, and its gap says so, while the other questions of the row still go out.
Nothing here widens the worker's evidence or tools: trimmed material stays reachable only through the
same bounded expansion by identity the worker already had.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import json
from typing import Any, Callable, Iterable, Mapping, Sequence

from appsec_review.inference.request import ReviewModelRequest, review_prompt
from appsec_review.storage import canonical_json

from .call_context import REACHED, keep_links
from .gap_counts import asked_places, condensed, condensed_reason, with_condensed_gaps
from .known_callers import KNOWN_CALLERS
from .request_code import called_function

REQUEST_RULE = "appsec-review/owasp-request-assembly/2"
# Package fields that hold batch-shared material and leave the row view.
MAX_NAMED_FILES = 24  # of a row's expansion identities, the most useful first
_HOISTED = frozenset({"expansion_identities", "expansion_paths", "near_files", REACHED, KNOWN_CALLERS, "routing_context",
                      "graph_context", "limitations", "retrieval_manifest", "guidance", "evidence_references", "proof_obligations", "component", "looked_up"})
# Per looked-up record the questions it is for, so that a split keeps the record with them.
SLICED_WITH = "looked_up"
OWN_ROOM = "own_room"  # set on its entries when every question has its own room for looked-up source
_ROW_COMPONENT_KEYS = ("target_id", "project_id", "component_id")
_SHARED_COMPONENT_KEYS = ("roles", "evidence")
# Obligation fields that repeat the control's proof procedure verbatim on every obligation of a row.
_PROCEDURE_KEYS = ("rule_version", "control_identity", "component_id", "procedure", "invariant",
                   "caller_dependence", "prerequisites",
                   "subject_scope", "criteria", "evidence_mode", "required_categories", "static_limits",
                   "insufficient")
LOOKED_UP_TIER = "looked_up_source"
TRIM_TIERS = ("graph_context", "routing_context", "limitations", LOOKED_UP_TIER, "distant_evidence",
              "uncited_evidence")
READING_RULE = ("Each row cites its evidence by evidence_ids into `evidence`; its component context is under "
                "`components`; the fields of a row's `procedure` apply to every one of its proof_obligations. "
                "`expansion_paths` names the files of a row's expansion_identities, nearest to its questions first. "
                "`trimmed` names material omitted for the input budget; it stays reachable only through the "
                "retrieve action by identity.")


def estimate_tokens(value: Any) -> int:
    """Budget serialized provider text at 2.8 bytes/token, plus 15% and 256 framing tokens."""
    system_bytes = 0
    if isinstance(value, ReviewModelRequest):
        separate_system = value.provider == "anthropic-api"
        if separate_system:
            system_bytes = len(value.guidance_text.encode("utf-8"))
        value = review_prompt(value, include_guidance=not separate_system)
    # The transports use json.dumps defaults for spaces and escaping, not canonical_json.
    size = system_bytes + len(json.dumps(value).encode("utf-8"))
    return 256 + (size * 115 + 279) // 280


def without_location(manifest: Any) -> Any:
    """A manifest reference by content alone: its path names the attempt that holds the copy, so it
    would make the same question a new one in every attempt."""
    if isinstance(manifest, Mapping) and manifest.get("sha256"):
        return {name: value for name, value in manifest.items() if name != "path"}
    return manifest


def _common(values: Sequence[Sequence[str]]) -> list[str]:
    if not values:
        return []
    shared = set(values[0])
    for item in values[1:]:
        shared &= set(item)
    return sorted(shared)


def reading_order(package: Mapping[str, Any]) -> list[str]:
    """The files a package may read: those of its questions, those around them, those of its context, the rest."""
    listed = package.get("expansion_identities", ())
    cited = {identity for item in package.get("proof_obligations", ()) for identity in item.get("evidence_ids", ())}
    first, last = [], []
    for record in package.get("evidence_references", ()):
        identity = (record.get("reference") or {}).get("source_identity")
        (first if record.get("evidence_id") in cited else last).append(identity)
    near = [identity for primary, files in package.get("near_files", {}).items() if primary in cited
            for identity in files]
    known = set(listed)
    return list(dict.fromkeys([*(item for item in (*first, *near, *last) if item in known), *listed]))


def assemble(packages: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """The worker's view of a batch: shared evidence, component context and procedures referenced by id."""
    evidence: dict[str, Any] = {}
    components: dict[str, dict[str, Any]] = {}
    manifests: list[Any] = []
    rows: list[dict[str, Any]] = []
    packages_by_cid: dict[str, list[Mapping[str, Any]]] = {}
    for package in packages:
        packages_by_cid.setdefault(str(package["component"]["component_id"]), []).append(package)
    limitations_by_cid = {
        cid: _common([tuple(str(item) for item in pkg.get("limitations", ())) for pkg in group])
        for cid, group in packages_by_cid.items()
    }
    asked = asked_places(packages)
    paths: dict[str, str] = {}

    def _merge_component_records(group: Sequence[Mapping[str, Any]], field_name: str) -> list[Any]:
        seen: set[bytes] = set()
        merged: list[Any] = []
        for pkg in group:
            for item in pkg.get(field_name, ()):
                encoded = canonical_json(item)
                if encoded not in seen:
                    seen.add(encoded)
                    merged.append(item)
        return merged

    for package in packages:
        component = package["component"]
        cid = str(component["component_id"])
        if cid not in components:
            group = packages_by_cid[cid]
            components[cid] = {
                **{key: component[key] for key in _SHARED_COMPONENT_KEYS if key in component},
                "routing_context": _merge_component_records(group, "routing_context"),
                "graph_context": _merge_component_records(group, "graph_context"),
                "limitations": condensed(limitations_by_cid[cid], asked, prefix=f"{cid}: "),
            }
        manifest = without_location(package.get("retrieval_manifest"))
        if manifest is not None and manifest not in manifests:
            manifests.append(manifest)
        evidence_ids: list[str] = []
        for record in package.get("evidence_references", ()):
            identity = record.get("evidence_id")
            if not isinstance(identity, str) or not identity:
                # Accepted records carry evidence_id; a record without one is keyed by its own content.
                identity = "content:" + hashlib.sha256(canonical_json(record)).hexdigest()
            if identity not in evidence:
                evidence[identity] = with_condensed_gaps(record, asked)
            if identity not in evidence_ids:
                evidence_ids.append(identity)
        obligations = list(package.get("proof_obligations", ()))
        procedure: dict[str, Any] = {}
        for key in _PROCEDURE_KEYS:
            encoded = {canonical_json(item[key]) for item in obligations if key in item}
            if obligations and len(encoded) == 1 and all(key in item for item in obligations):
                procedure[key] = obligations[0][key]
        files = reading_order(package)
        named = {**{record["reference"]["source_identity"]: record["reference"]["locator"]["path"]
                    for record in package.get("evidence_references", ())
                    if ((record.get("reference") or {}).get("locator") or {}).get("path")
                    and record["reference"].get("source_identity")}, **package.get("expansion_paths", {})}
        paths.update({item: named[item] for item in files[:MAX_NAMED_FILES] if item in named})
        rows.append({
            **{key: value for key, value in package.items() if key not in _HOISTED},
            **({"expansion_identities": files} if "expansion_identities" in package else {}),
            "component": {key: component[key] for key in _ROW_COMPONENT_KEYS if key in component},
            "evidence_ids": evidence_ids,
            "procedure": procedure,
            "proof_obligations": [
                {key: condensed_reason(value, asked) if key == "reason" and isinstance(value, str) else value
                 for key, value in item.items() if key not in procedure} for item in obligations],
            "limitations": condensed([item for item in package.get("limitations", ())
                                      if str(item) not in limitations_by_cid[cid]], asked, prefix=f"{cid}: "),
        })
    view: dict[str, Any] = {
        "rule": REQUEST_RULE, "reading_rule": READING_RULE,
        "evidence": evidence, "components": components, "packages": rows,
    }
    if paths:
        view["expansion_paths"] = paths
    if manifests:
        view["retrieval_manifest"] = manifests[0] if len(manifests) == 1 else manifests
    return view


def _cited(view: Mapping[str, Any]) -> set[str]:
    return {identity for row in view["packages"] for item in row["proof_obligations"]
            for identity in item.get("evidence_ids", ()) if item.get("supported")}


def _apply(view: dict[str, Any], tier: str) -> dict[str, Any] | None:
    """Apply one trim tier in place; the note of what was omitted, or None when the tier had nothing."""
    if tier == "graph_context":
        count = sum(len(item["graph_context"]) for item in view["components"].values())
        if not count:
            return None
        for item in view["components"].values():
            item["graph_context"] = []
        return {"graph_context_records_omitted": count}
    if tier == "routing_context":
        omitted = 0
        for item in view["components"].values():
            kept = [record for record in item["routing_context"]
                    if isinstance(record, Mapping) and record.get("classifies_component")]
            omitted += len(item["routing_context"]) - len(kept)
            item["routing_context"] = kept
        if not omitted:
            return None
        return {"routing_context_records_omitted": omitted, "kept": "component-classifying records"}
    if tier == "limitations":
        count = sum(len(item["limitations"]) for item in view["components"].values())
        if not count:
            return None
        for item in view["components"].values():
            item["limitations"] = []
        return {"component_limitations_omitted": count}
    if tier in {LOOKED_UP_TIER, "distant_evidence", "uncited_evidence"}:
        cited = _cited(view)
        kept = {link["evidence_id"] for row in view["packages"] for link in row.get("call_context", {}).get("links", ())
                if link["relation"] == "caller" or called_function(str((view["evidence"].get(link["evidence_id"], {}).get(
                    "source_subject") or {}).get("name", ""))) == 0}
        chosen = {LOOKED_UP_TIER: lambda identity, record: record.get("looked_up"),
                  # The callers and the called checks that the code graph linked are the last context to go.
                  "distant_evidence": lambda identity, record: identity not in kept,
                  "uncited_evidence": lambda identity, record: True}[tier]
        omitted = sorted(identity for identity, record in view["evidence"].items()
                         if identity not in cited and chosen(identity, record))
        if not omitted:
            return None
        cited = set(view["evidence"]) - set(omitted)
        for identity in omitted:
            del view["evidence"][identity]
        for row in view["packages"]:
            row["evidence_ids"] = [identity for identity in row["evidence_ids"] if identity in cited]
        view["packages"] = [keep_links(row, primaries=cited, records=cited) for row in view["packages"]]
        return {f"{tier}_records_omitted": len(omitted)}
    raise ValueError(f"unknown trim tier: {tier}")


def trim(view: Mapping[str, Any], *, estimate: Callable[[Mapping[str, Any]], int], budget: int,
         before: int, tiers: Sequence[str] = TRIM_TIERS) -> tuple[dict[str, Any], list[str], int]:
    """Trim a one-row view tier by tier until the request fits; the view, the tiers applied, the estimate."""
    trimmed = {**view, "evidence": dict(view["evidence"]),
               "components": {key: dict(value) for key, value in view["components"].items()},
               "packages": [dict(row) for row in view["packages"]]}
    applied: list[str] = []
    notes: dict[str, Any] = {}
    size = before
    for tier in tiers:
        note = _apply(trimmed, tier)
        if note is None:
            continue
        applied.append(tier)
        notes[tier] = note
        trimmed["trimmed"] = {"rule": REQUEST_RULE, "reason": "input_budget", "estimate_before": before,
                              "max_input_tokens": budget, "tiers": list(applied), "omitted": notes}
        size = estimate(trimmed)
        if size <= budget:
            break
    return trimmed, applied, size


@dataclass(frozen=True, slots=True)
class Part:
    """One request-sized slice of a batch: its packages, the view the worker reads and the estimate."""

    packages: tuple[Mapping[str, Any], ...]
    view: Mapping[str, Any]
    estimate: int
    dispatch: bool
    gaps: Mapping[str, tuple[str, ...]] = field(default_factory=dict)

    @property
    def row_ids(self) -> tuple[str, ...]:
        return tuple(str(package.get("row_id", f"row-{index}")) for index, package in enumerate(self.packages))


def _slice_package_obligations(package: Mapping[str, Any],
                               obligations: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    cited = {identity for item in obligations for identity in item.get("evidence_ids", ())}
    all_refs = list(package.get("evidence_references", ()))
    primary_refs = [record for record in all_refs if record.get("evidence_id") in cited]
    prereq_refs: list[Mapping[str, Any]] = []
    if any(item.get("supported") and (item.get("subject") or {}).get("language") == "c-cpp" for item in obligations):
        from .evidence import prerequisite_binding
        for candidate in all_refs:
            if candidate.get("evidence_id") in cited:
                continue
            for primary in primary_refs:
                try:
                    prerequisite_binding(primary, candidate)
                    prereq_refs.append(candidate)
                    break
                except (ValueError, KeyError, TypeError):
                    continue
    sliced = keep_links(package, primaries=cited, records={record.get("evidence_id") for record in all_refs})
    chosen = {record.get("evidence_id") for record in (*primary_refs, *prereq_refs)}
    linked = {link["evidence_id"] for link in sliced.get("call_context", {}).get("links", ())} - chosen
    questions = {item.get("obligation_id") for item in obligations}
    looked_up = [item for item in package.get(SLICED_WITH, ()) if questions & set(item["obligation_ids"])]
    linked |= {item["evidence_id"] for item in looked_up} - chosen
    refs = [*primary_refs, *prereq_refs, *(record for record in all_refs if record.get("evidence_id") in linked)]
    expansion = sorted(
        set(package.get("expansion_identities", ()))
        | {record["reference"]["source_identity"] for record in all_refs
           if isinstance(record.get("reference"), Mapping) and record["reference"].get("source_identity")}
    )
    sliced.update(proof_obligations=list(obligations), evidence_references=refs)
    for unsent in (REACHED, KNOWN_CALLERS):
        if own := {identity: items for identity, items in package.get(unsent, {}).items() if identity in cited}:
            sliced[unsent] = own
        else:
            sliced.pop(unsent, None)
    if looked_up:
        sliced[SLICED_WITH] = looked_up
    else:
        sliced.pop(SLICED_WITH, None)
    if expansion:
        sliced["expansion_identities"] = expansion
    return sliced


def _not_dispatched(packages: Sequence[Mapping[str, Any]], view: Mapping[str, Any], tiers: Sequence[str], *,
                    row_id: str, size: int, after: int, budget: int) -> Part:
    """A part that is accounted for but never sent: its questions cannot travel with their own source."""
    questions = [str((item.get("subject") or {}).get("name") or item.get("obligation_id"))
                 for package in packages for item in package.get("proof_obligations", ()) if item.get("supported")]
    names = ", ".join(tiers) if tiers else "nothing trimmable"
    gap = (f"input_budget: request estimate {after} tokens exceeds max_input_tokens {budget} after trimming "
           f"{names} (untrimmed estimate {size}); row not dispatched")
    if questions:
        gap = (f"{gap.removesuffix('row not dispatched')}{len(questions)} question(s) not dispatched because the "
               f"cited source does not fit, so nothing is concluded about: {', '.join(questions)}")
    return Part(tuple(packages), view, after, False, {row_id: (gap,)})


def asked_apart(package: Mapping[str, Any], tiers: Iterable[str]) -> bool:
    """Whether its questions are asked apart, before the source that was looked up for them is left out."""
    return LOOKED_UP_TIER in tiers and any(item.get(OWN_ROOM) for item in package.get(SLICED_WITH, ()))


def _split_obligations(package: Mapping[str, Any], *, estimate: Callable[[Mapping[str, Any]], int],
                       budget: int, max_supported_obligations: int | None = None) -> list[Part] | None:
    all_obligations = list(package.get("proof_obligations", ()))
    supported = [item for item in all_obligations if item.get("supported")]
    unsupported = [item for item in all_obligations if not item.get("supported")]
    if len(supported) <= 1:
        return None
    row_id = str(package.get("row_id", "row-0"))
    headroom_budget = max(1, budget * 4 // 5)

    def _fit_slice(items: Sequence[Mapping[str, Any]], *, include_unsupported: bool) -> list[Part]:
        if max_supported_obligations is not None and len(items) > max_supported_obligations and len(items) > 1:
            middle = len(items) // 2
            left = _fit_slice(items[:middle], include_unsupported=include_unsupported)
            right = _fit_slice(items[middle:], include_unsupported=False)
            return [*left, *right]
        slice_obligations = [*items, *(unsupported if include_unsupported else ())]
        sub_pkg = _slice_package_obligations(package, slice_obligations)
        sub_view = assemble((sub_pkg,))
        sub_size = estimate(sub_view)
        target = headroom_budget if len(items) > 1 else budget
        if sub_size <= target:
            return [Part((sub_pkg,), sub_view, sub_size, True)]
        sub_trimmed, sub_tiers, sub_after = trim(sub_view, estimate=estimate, budget=target, before=sub_size)
        if "trimmed" in sub_trimmed:
            sub_trimmed["trimmed"]["max_input_tokens"] = budget
        if sub_after <= target and not (len(items) > 1 and asked_apart(sub_pkg, sub_tiers)):
            names = ", ".join(sub_tiers) if sub_tiers else "nothing trimmable"
            gap = (f"input_budget: request estimate {sub_size} tokens exceeded max_input_tokens {budget}; trimmed "
                   f"{names} to {sub_after} tokens; omitted material stays reachable only through bounded "
                   "expansion by identity")
            return [Part((sub_pkg,), sub_trimmed, sub_after, True, {row_id: (gap,)})]
        if len(items) > 1:
            middle = len(items) // 2
            left = _fit_slice(items[:middle], include_unsupported=include_unsupported)
            right = _fit_slice(items[middle:], include_unsupported=False)
            return [*left, *right]
        return [_not_dispatched((sub_pkg,), sub_trimmed, sub_tiers, row_id=row_id, size=sub_size,
                                after=sub_after, budget=budget)]

    middle = len(supported) // 2
    parts = [*_fit_slice(supported[:middle], include_unsupported=True),
             *_fit_slice(supported[middle:], include_unsupported=False)]
    refused = [part for part in parts if not part.dispatch]
    if len(refused) < 2:
        return parts
    # One counted gap for all of them, with the estimate of the one that came closest to fitting.
    closest = min(refused, key=lambda part: part.estimate)
    together = _slice_package_obligations(
        package, [item for part in refused for item in part.packages[0]["proof_obligations"]])
    return [*(part for part in parts if part.dispatch),
            _not_dispatched((together,), closest.view, (closest.view.get("trimmed") or {}).get("tiers", ()),
                            row_id=row_id, size=estimate(assemble(closest.packages)), after=closest.estimate,
                            budget=budget)]


def plan_parts(packages: Sequence[Mapping[str, Any]], *, estimate: Callable[[Mapping[str, Any]], int],
               budget: int, max_supported_obligations: int | None = None) -> list[Part]:
    """Split a batch until each part fits ``budget`` and ``max_supported_obligations``; trim a lone row that does not.

    ``estimate`` measures the full request built around a view (guidance, contract, transcript and
    limits included), so the plan uses the same number the dispatch check uses.
    """
    if type(budget) is not int or budget < 1:
        raise ValueError("input token budget must be a positive integer")
    if max_supported_obligations is not None and (
        type(max_supported_obligations) is not int or max_supported_obligations < 1
    ):
        raise ValueError("max_supported_obligations must be a positive integer")
    supported_count = sum(
        1 for pkg in packages for item in pkg.get("proof_obligations", ()) if item.get("supported")
    )
    if max_supported_obligations is not None and supported_count > max_supported_obligations:
        if len(packages) > 1:
            middle = len(packages) // 2
            return [
                *plan_parts(packages[:middle], estimate=estimate, budget=budget,
                            max_supported_obligations=max_supported_obligations),
                *plan_parts(packages[middle:], estimate=estimate, budget=budget,
                            max_supported_obligations=max_supported_obligations),
            ]
        if len(packages) == 1:
            split = _split_obligations(packages[0], estimate=estimate, budget=budget,
                                       max_supported_obligations=max_supported_obligations)
            if split is not None:
                return split
    view = assemble(packages)
    size = estimate(view)
    if size <= budget or not packages:
        return [Part(tuple(packages), view, size, True)]
    if len(packages) > 1:
        middle = len(packages) // 2
        return [
            *plan_parts(packages[:middle], estimate=estimate, budget=budget,
                        max_supported_obligations=max_supported_obligations),
            *plan_parts(packages[middle:], estimate=estimate, budget=budget,
                        max_supported_obligations=max_supported_obligations),
        ]
    row_id = str(packages[0].get("row_id", "row-0"))
    trimmed, tiers, after = trim(view, estimate=estimate, budget=budget, before=size)
    headroom_budget = max(1, budget * 4 // 5)
    if after > headroom_budget or asked_apart(packages[0], tiers):
        split = _split_obligations(packages[0], estimate=estimate, budget=budget,
                                   max_supported_obligations=max_supported_obligations)
        if split is not None:
            return split
    names = ", ".join(tiers) if tiers else "nothing trimmable"
    if after <= budget:
        gap = (f"input_budget: request estimate {size} tokens exceeded max_input_tokens {budget}; trimmed "
               f"{names} to {after} tokens; omitted material stays reachable only through bounded "
               "expansion by identity")
        return [Part((packages[0],), trimmed, after, True, {row_id: (gap,)})]
    return [_not_dispatched((packages[0],), trimmed, tiers, row_id=row_id, size=size, after=after, budget=budget)]


def count_supported_obligations(packages: Sequence[Mapping[str, Any]]) -> int:
    return sum(
        1 for pkg in packages for item in pkg.get("proof_obligations", ()) if item.get("supported")
    )


def halve_part(
    part: Part,
    *,
    estimate: Callable[[Mapping[str, Any]], int],
    budget: int,
) -> list[Part] | None:
    """Split a multi-obligation ``Part`` into two non-empty halves (``N -> N/2``) for output-cap retry.

    Returns ``None`` when ``part`` carries ``<= 1`` supported obligation so single-obligation parts
    never recurse infinitely.
    """
    packages = list(part.packages)
    total_supported = count_supported_obligations(packages)
    if total_supported <= 1:
        return None
    per_pkg_supported = [
        sum(1 for item in pkg.get("proof_obligations", ()) if item.get("supported"))
        for pkg in packages
    ]
    non_empty_pkg_indices = [idx for idx, count in enumerate(per_pkg_supported) if count > 0]
    if len(non_empty_pkg_indices) >= 2:
        target_half = total_supported // 2
        best_mid = non_empty_pkg_indices[0] + 1
        best_dist = abs(sum(per_pkg_supported[:best_mid]) - target_half)
        for cand_mid in range(non_empty_pkg_indices[0] + 1, non_empty_pkg_indices[-1] + 1):
            left_sup = sum(per_pkg_supported[:cand_mid])
            right_sup = total_supported - left_sup
            if left_sup < 1 or right_sup < 1:
                continue
            dist = abs(left_sup - target_half)
            if dist < best_dist:
                best_dist = dist
                best_mid = cand_mid
        left_pkgs = packages[:best_mid]
        right_pkgs = packages[best_mid:]
    else:
        target_idx = non_empty_pkg_indices[0]
        target_pkg = packages[target_idx]
        all_obs = list(target_pkg.get("proof_obligations", ()))
        supported = [item for item in all_obs if item.get("supported")]
        unsupported = [item for item in all_obs if not item.get("supported")]
        if len(supported) <= 1:
            return None
        middle = len(supported) // 2
        left_target = _slice_package_obligations(target_pkg, [*supported[:middle], *unsupported])
        right_target = _slice_package_obligations(target_pkg, supported[middle:])
        companion_before = packages[:target_idx]
        companion_after = packages[target_idx + 1:]
        left_pkgs = [*companion_before, left_target, *companion_after]
        right_pkgs = [right_target]
    return [
        *plan_parts(left_pkgs, estimate=estimate, budget=budget),
        *plan_parts(right_pkgs, estimate=estimate, budget=budget),
    ]


__all__ = [
    "Part",
    "READING_RULE",
    "REQUEST_RULE",
    "TRIM_TIERS",
    "assemble",
    "count_supported_obligations",
    "estimate_tokens",
    "halve_part",
    "plan_parts",
    "trim",
]
