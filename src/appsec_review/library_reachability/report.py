"""The analysis as a short Markdown page."""
from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from typing import Any

from .linkage import LINKED
from .score import ATTACKER, CODE_ABSENT, FIXED, NOT_PRESENT, PRESENT, STATUSES, TRUSTED, UNPROVEN

LABELS = {ATTACKER: "Reachable with attacker input", UNPROVEN: "Reachable, input not proven", TRUSTED: "Reachable, trusted input only",
          PRESENT: "Present, reachability unknown", CODE_ABSENT: "Version matches, but the vulnerable code isn't in this copy",
          NOT_PRESENT: "Vulnerable function not in this binary", FIXED: "Fixed in this copy"}
_MAX_ROWS = 200
_LISTED_SCOPES = 5


def cell(value: object) -> str:
    """Text that can't break out of a table cell."""
    return " ".join(str("" if value is None else value).replace("\\", "\\\\").replace("|", "\\|").replace("<", "&lt;").replace("`", "'").split())


def purl(library: str, version: str | None) -> str:
    return f"pkg:generic/{library}" + (f"@{version}" if version else "")


def grouped(rows: Iterable[Mapping[str, Any]]) -> list[list[Mapping[str, Any]]]:
    """Rows of one CVE and library version together, the worst status first."""
    groups: dict[tuple[str, str, str], list[Mapping[str, Any]]] = {}
    for row in rows:
        groups.setdefault((row["library"], str(row.get("version") or ""), row["cve_id"]), []).append(row)
    return [sorted(groups[key], key=lambda row: (STATUSES.index(row["status"]), row["binary"], row["id"])) for key in sorted(groups)]


def gap_texts(gaps: Sequence[Mapping[str, str]]) -> list[str]:
    """One text per kind of gap; the summary keeps every single one."""
    kinds: dict[str, list[Mapping[str, str]]] = {}
    for item in gaps:
        kinds.setdefault(item["gap"], []).append(item)
    texts = []
    for name, items in sorted(kinds.items()):
        scopes = sorted({item["scope"] for item in items})
        more = f" and {len(scopes) - _LISTED_SCOPES} more" if len(scopes) > _LISTED_SCOPES else ""
        texts.append(f"{name} ({', '.join(scopes[:_LISTED_SCOPES])}{more}): {items[0]['effect']}"[:480])
    return texts


def render(summary: Mapping, rows: Sequence[Mapping]) -> str:
    """Findings first, then what is linked where, then what the analysis couldn't see."""
    metrics = summary["metrics"]
    lines = ["# Known vulnerabilities in bundled libraries", "", f"Run `{cell(summary['run_id'])}`. " + _feeds(summary["feeds"]), "",
             f"{metrics['cves']['distinct']} CVEs match {len({row['instance_id'] for row in rows})} library copies in binaries "
             f"({len(rows)} results).", "", "| Result | Count |", "|---|---:|"]
    lines += [f"| {LABELS[name]} | {metrics['statuses'][name]} |" for name in STATUSES if metrics["statuses"][name]]
    lines += ["", "## Results", ""]
    if not rows:
        lines += ["No known vulnerability matched. Read the gaps below before you take this as good news.", ""]
    for status in STATUSES:
        chosen = [row for row in rows if row["status"] == status]
        if not chosen:
            continue
        lines += [f"### {LABELS[status]}", "", "| CVE | CVSS | EPSS | KEV | Library | Binary | Confidence | Why |", "|---|---:|---:|---|---|---|---|---|"]
        for row in chosen[:_MAX_ROWS]:
            score = row["score"]
            lines.append("| " + " | ".join(cell(value) for value in (
                row["cve_id"], score["cvss_base"] if score["cvss_base"] is not None else "?", (score["epss"] or {}).get("score", "?"),
                "yes" if (score["kev"] or {}).get("listed") else "", f"{row['library']} {row['version']}", row["binary"] or "none checked",
                row["confidence"], row["reason"])) + " |")
        if len(chosen) > _MAX_ROWS:
            lines += ["", f"{len(chosen) - _MAX_ROWS} more are in `vulnerabilities.jsonl`."]
        lines.append("")
        if status in (ATTACKER, UNPROVEN, TRUSTED):
            lines += _paths(chosen)
    lines += ["## Libraries", "", "| Library | Version | Version is | Linkage | Binary | Built only when |", "|---|---|---|---|---|---|"]
    linked = [item for item in summary["instances"] if item["linkage"] in LINKED or item["gaps"]]
    lines += ["| " + " | ".join(cell(value) for value in (
        item["library"], item["version"] or "unknown", item["version_state"], item["linkage"], item["binary"] or "none checked",
        "; ".join(item["recipe_conditions"][:3]))) + " |" for item in linked[:_MAX_ROWS]]
    if len(linked) > _MAX_ROWS:
        lines += ["", f"{len(linked) - _MAX_ROWS} more are in `library-reachability.json`."]
    lines += ["", "## Gaps", ""]
    lines += [f"- **{cell(item['gap'])}** ({cell(item['scope'])}): {cell(item['effect'])}" for item in summary["gaps"][:_MAX_ROWS]] or ["None recorded."]
    if len(summary["gaps"]) > _MAX_ROWS:
        lines.append(f"- {len(summary['gaps']) - _MAX_ROWS} more are in `library-reachability.json`.")
    return "\n".join(lines) + "\n"


def _feeds(feeds: Mapping[str, Mapping]) -> str:
    dates = [f"{cell(name)} {cell(str(item.get('date') or 'date unknown')[:10])}" for name, item in sorted(feeds.items())]
    return "Feeds: " + ", ".join(dates) + "." if dates else "No vulnerability feed was available."


def _paths(rows: Iterable[Mapping]) -> list[str]:
    seen, lines = set(), []
    for row in rows:
        path = row["example_path"]
        if not path or (row["cve_id"], tuple(path["functions"])) in seen:
            continue
        seen.add((row["cve_id"], tuple(path["functions"])))
        lines.append(f"- {row['cve_id']} in `{cell(row['binary'] or 'source')}`: " + " → ".join(f"`{cell(name)}`" for name in path["functions"]))
    return ["Example paths:", "", *lines[:_MAX_ROWS], ""] if lines else []
