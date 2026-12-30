"""What the accepted evidence records about a lead that code lines cannot settle, for the first check.

A dependency advisory, a property of a built file or a finding without a line is not a statement about a piece of code.
The first check judges such a lead from its producer's own record instead: the affected package and version, the
advisory's text and fixed versions, whether the program uses the package, or the checked property and its value. The
record is bounded: identities, hashes and provenance are left out, credentials are redacted, and fields that do not fit
are named. How severe the scanner calls the finding is left out too: the first check rates it on its own.
"""
from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
import json
import re
from typing import Any

from appsec_review.review.lead_families import Lead
from appsec_review.review.secret_redaction import redact_message_for_request

RECORD_CHARS = 6_000                # of one record as JSON
TEXT_CHARS = 1_500
MAX_ITEMS = 10
MAX_DEPTH = 4
MAX_IMPORTS = 8
# A lookup: structured filters in, rows and in words why they may be incomplete out.
Find = Callable[..., tuple[list[Mapping[str, Any]], str | None]]
_NAMED_IDS = frozenset({"advisory_id", "check_id", "cve_id", "cve_ids", "rule_id"})
_BOOKKEEPING = re.compile(r"(?:^|_)(?:sha256|digest|identity|identities|ids?|schema|ms|bytes)$"
                          r"|^(?:common|observation|provenance)")
_RATING = re.compile(r"severity|cvss|priority|(?:^|_)scores?(?:_|$)", re.IGNORECASE)
_RATING_TAG = re.compile(r"external/cert/(?!id/)", re.IGNORECASE)      # its severity, priority and level
_RANGE = re.compile(r"version|range|fixed", re.IGNORECASE)


def _bounded(value: Any, depth: int = 0) -> Any:
    if isinstance(value, str):
        return redact_message_for_request(value, bound=TEXT_CHARS)
    if isinstance(value, Mapping):
        if depth >= MAX_DEPTH:
            return None
        return {str(key): kept for key, item in sorted(value.items(), key=lambda pair: str(pair[0]))
                if (key in _NAMED_IDS or not (_BOOKKEEPING.search(str(key)) or _RATING.search(str(key))))
                and (kept := _bounded(item, depth + 1)) not in (None, "", [], {})}
    if isinstance(value, Sequence):
        value = [item for item in value if not (isinstance(item, str) and _RATING_TAG.match(item))]
        kept = [item for item in (_bounded(item, depth + 1) for item in value[:MAX_ITEMS])
                if item not in (None, "", [], {})]
        return [*kept, f"... {len(value) - MAX_ITEMS} more"] if len(value) > MAX_ITEMS else kept
    return value


def _size(value: Any) -> int:
    return len(json.dumps(value, sort_keys=True, ensure_ascii=False))


def package_name(lead: Lead, payload: Mapping[str, Any]) -> str | None:
    named = lead.package_hint or payload.get("package_name") or payload.get("package")
    return named.strip() or None if isinstance(named, str) else None


def _of_package(rows: Sequence[Mapping[str, Any]], package: str) -> list[Mapping[str, Any]]:
    """The payloads that concern ``package``: one advisory can cover several packages."""
    return [payload for row in sorted(rows, key=lambda row: str(row.get("identity")))
            if isinstance(payload := row.get("payload"), Mapping)
            and str(payload.get("package_name") or "").casefold() == package.casefold()]


def _advisories(lead: Lead) -> list[dict[str, Any]]:
    shown = []
    for item in (lead.advisory or {}).get("advisories") or ():
        osv = item.get("osv") or {}
        shown.append(_bounded({
            "advisory_id": item.get("advisory_id"), "cve_ids": item.get("cve_ids"), "package": item.get("package"),
            "version": item.get("version"), "summary": osv.get("summary"),
            "fixed_versions": osv.get("fixed_versions"), "withdrawn": osv.get("withdrawn"),
            "descriptions": [entry.get("description") for entry in item.get("nvd") or ()],
            "known_exploited": any(entry.get("listed") for entry in item.get("kev") or ()) or None,
            "not_known": item.get("gaps")}))
    return [item for item in shown if item]


def _usage(rows: Sequence[Mapping[str, Any]], package: str) -> dict[str, Any] | None:
    """How the program refers to the package, from the accepted reachability records."""
    found = _of_package(rows, package)
    if not found:
        return None
    payload = found[0]
    sites = [site for site in payload.get("call_sites") or () if isinstance(site, Mapping)]
    names = sorted({str(site["symbol"]) for site in sites if site.get("symbol")})
    return _bounded({
        "reachability": payload.get("reachability"), "direct": payload.get("direct"),
        "used_through": payload.get("ffi_mechanisms"), "affected_symbols": payload.get("affected_symbols"),
        "imports_or_calls": names[:MAX_IMPORTS],
        "source_files": len({site.get("file_sha256") for site in sites if site.get("file_sha256")}) or None})


def evidence_record(lead: Lead, find: Find) -> tuple[dict[str, Any] | None, str | None]:
    """The record of ``lead``, and why it could not be read. Both are ``None`` when the indexes hold no record."""
    rows, cut = find(identity=lead.observation_id)
    payload = next((row["payload"] for row in rows if isinstance(row.get("payload"), Mapping)), None)
    if payload is None:
        return None, cut
    record: dict[str, Any] = {}
    package = package_name(lead, payload)
    if package is not None:
        record["package"] = package
        if advisories := _advisories(lead):
            record["advisories"] = advisories
        if not payload.get("description") and not any(
                item.get("summary") or item.get("descriptions") for item in advisories):
            others, _cut = find(kind="tool_observation", name=lead.rule_id)
            other = next((item for item in _of_package(others, package) if item.get("description")), None)
            if other is not None:       # another scanner's record of the same advisory for the same package
                record["advisory_text"] = _bounded({
                    "description": other["description"], "package_version": other.get("package_version"),
                    "affected": {key: value for key, value in (other.get("matched_row") or {}).items()
                                 if _RANGE.search(str(key))}})
        signals, cut = find(kind="review_signal", name=f"SCA reachability {lead.rule_id}")
        record["usage"] = _usage(signals, package) or {
            "not_known": cut or "no accepted record says whether the program uses the package"}
    fields = _bounded(payload)
    left_out = []
    shown: dict[str, Any] = {}
    room = RECORD_CHARS - _size(record)
    for key in sorted(fields, key=lambda key: (_size(fields[key]), key)):
        size = _size({key: fields[key]})
        if size <= room:
            shown[key] = fields[key]
            room -= size
        else:
            left_out.append(key)
    record["scanner_record"] = dict(sorted(shown.items()))
    if left_out:
        record["left_out"] = f"over the size limit: {', '.join(sorted(left_out))}"[:300]
    return record, None


__all__ = ["RECORD_CHARS", "evidence_record", "package_name"]
