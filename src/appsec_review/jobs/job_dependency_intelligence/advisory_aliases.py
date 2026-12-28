"""One row per vulnerability of a package, however many advisory databases describe it.

OSV publishes the same vulnerability under several ids (``GHSA-``, ``PYSEC-``, ``CVE-``) and scanners and the NVD
lookup add their own. Records of one package are united as follows:

* A record without a CVE takes the CVEs of the records it shares an id or alias with, when those agree on them.
  When they do not, it stays a row of its own: it names something related, and does not say which one it is.
* Two CVEs share a row only if every record that names one also names the other. A record listing two CVEs that
  other records report separately therefore supports both rows and never joins them.

Each CVE of a package is in exactly one row.
"""

from __future__ import annotations

import re
from typing import Any, Iterable, Mapping, Sequence

_SEVERITY = {"low": 1, "medium": 2, "moderate": 2, "high": 3, "critical": 4}


def _cve_order(cve: str) -> tuple[int, ...]:
    return tuple(int(part) for part in re.findall(r"\d+", cve))


def _names(record: Mapping[str, Any]) -> set[str]:
    return {str(name).upper() for name in (record["advisory_id"], *record["aliases"])}


def best_severity(*severities: Any) -> str | None:
    """The highest label; the first of equals, so a source's own spelling stays."""
    found = [value for value in severities if isinstance(value, str) and value.strip()]
    return max(found, key=lambda value: _SEVERITY.get(value.strip().casefold(), 0), default=None)


def _inherited_cves(records: Sequence[Mapping[str, Any]]) -> tuple[list[frozenset[str]], list[list[int]]]:
    """The CVEs of each record, and the records that share a vulnerability without having any."""
    cves = [frozenset(record["cve_ids"]) for record in records]
    names = [_names(record) for record in records]
    groups: list[tuple[set[str], list[int]]] = []
    for index, own in enumerate(cves):
        if own:
            continue
        joined, members = set(names[index]), [index]
        apart = []
        for group in groups:
            if group[0] & names[index]:
                joined |= group[0]
                members += group[1]
            else:
                apart.append(group)
        groups = [*apart, (joined, members)]
    unnumbered = []
    for joined, members in groups:
        linked = {cves[index] for index, own in enumerate(names) if records[index]["cve_ids"] and own & joined}
        common = min(linked, key=len, default=frozenset())
        if common and all(common <= other for other in linked):
            for index in members:
                cves[index] = common
        else:
            unnumbered.append(sorted(members))
    return cves, unnumbered


def _row(records: Sequence[Mapping[str, Any]], own: Sequence[Mapping[str, Any]], cves: frozenset[str]) -> dict[str, Any]:
    """``records`` support the row; ``own`` are those that describe exactly its CVEs."""
    if len(records) == 1 and frozenset(records[0]["cve_ids"]) == cves:
        advisory_id = records[0]["advisory_id"]
    else:
        advisory_id = min(cves, key=_cve_order) if cves else min(record["advisory_id"] for record in records)
    bound = [record for record in records if record["_binding_resolved"]]
    # The dependency's own spelling of the version wins over a scanner's.
    first = next((record for record in bound if record["package_version"] == record["_package"][2]), (bound or records)[0])
    aliases = {name for record in records for name in (record["advisory_id"], *record["aliases"])}
    return {
        **first,
        "_order": min(record["_order"] for record in records),
        "advisory_id": advisory_id,
        "cve_ids": sorted(cves),
        "aliases": sorted(name for name in aliases if name != advisory_id and name.upper() not in cves),
        "purl": first["purl"] or next((record["purl"] for record in bound or records if record["purl"]), None),
        "severity": best_severity(*(record["severity"] for record in own))
        or best_severity(*(record["severity"] for record in records)),
        "direct": any(record["direct"] for record in bound or records),
        "match_sources": set().union(*(record["match_sources"] for record in records)),
        "affected_symbols": set().union(*(record["affected_symbols"] for record in records)),
        "affected_modules": set().union(*(record["affected_modules"] for record in records)),
        "dependency_ids": set().union(*(record["dependency_ids"] for record in records)),
        "_binding_resolved": bool(bound),
        "_symbol_binding_allowed": bool(bound) and all(record["_symbol_binding_allowed"] for record in bound),
        "_qualified_symbols": set().union(*(record["_qualified_symbols"] for record in bound)),
    }


def unite_aliases(records: Iterable[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """The rows for ``records``, whose ``_package`` names the package version they are about."""
    packages: dict[tuple[str, ...], list[Mapping[str, Any]]] = {}
    for record in records:
        packages.setdefault(record["_package"], []).append(record)
    rows = []
    for members in packages.values():
        members = sorted(members, key=lambda record: (record["advisory_id"], not record["_binding_resolved"]))
        cves, unnumbered = _inherited_cves(members)
        support: dict[str, list[int]] = {}
        for index, listed in enumerate(cves):
            for cve in listed:
                support.setdefault(cve, []).append(index)
        partition: dict[tuple[int, ...], set[str]] = {}
        for cve, indexes in support.items():
            partition.setdefault(tuple(indexes), set()).add(cve)
        for indexes, listed in partition.items():
            rows.append(_row([members[index] for index in indexes],
                             [members[index] for index in indexes if cves[index] == listed], frozenset(listed)))
        rows.extend(_row([members[index] for index in indexes], [], frozenset()) for indexes in unnumbered)
    return sorted(rows, key=lambda row: (row["advisory_id"], row["_package"]))


__all__ = ["best_severity", "unite_aliases"]
