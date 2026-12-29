"""The analysis as a short Markdown page."""
from __future__ import annotations

from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from typing import Any

from . import fix_commits
from .linkage import LINKED
from .score import ATTACKER, CODE_ABSENT, CONDITION, FIXED, NOT_PRESENT, PRESENT, STATUSES, TRUSTED, UNPROVEN, rank

LABELS = {ATTACKER: "Reachable from code that handles untrusted input", UNPROVEN: "Reachable, input not proven", TRUSTED: "Reachable, trusted input only",
          PRESENT: "Present, reachability unknown", CONDITION: "Version matches, but this binary doesn't meet a condition of the vulnerability",
          CODE_ABSENT: "Version matches, but the vulnerable code isn't in this copy",
          NOT_PRESENT: "Vulnerable function not in this binary", FIXED: "Fixed in this copy"}
REASONS = {
    "in_no_checked_binary": ("The library was compiled, but no checked binary holds it", "check the binary that it was built for"),
    "only_a_string": ("The binary has only a text of the library", "symbols of that binary"),
    "only_a_file_named": ("The advisory names a file, but no function", "a rule in the pattern file, or the fix commit"),
    "no_function_known": ("No vulnerable function is known, and no call into the library was found", "a rule in the pattern file, or the fix commit"),
    "no_function_known_but_library_called": ("No vulnerable function is known, but the product calls the library", "a rule in the pattern file, or the fix commit"),
    "candidate_functions_absent": ("The functions that the fix changed aren't in the binary", "the fix commit, read by a person"),
    "caller_condition_not_found": ("Only some callers are affected, and they weren't found", "a person or model that reads the callers"),
    "no_caller_found": ("The function is there, but no caller outside the library was found", "a look at calls through pointers"),
    "only_possible_callers": ("Product code leads there, but one step on the way is only a pointer or an unclear name", "a look at that step, listed below"),
    "not_followed": ("The function is there, but calls couldn't be followed", "symbols or source of that binary"),
    "shared_address_only": ("Calls only reach an address that several functions share", "a build without identical code folding"),
}
FUNCTION_REASONS = {**fix_commits.REASONS, "no_data": "the pinned file of fix commits is missing or unusable",
                    "not_in_file": "the pinned file of fix commits was made without this CVE",
                    "fix_functions_not_in_this_copy": "the functions that the fix changed aren't in this copy under these names",
                    "fix_functions_not_in_symbols": "the fix is known, but the binary's symbols don't list the inner functions of the library"}
_MAX_ROWS = 200
_LISTED_BINARIES = 6
_LISTED_STEPS = 20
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
    return [sorted(groups[key], key=lambda row: (STATUSES.index(row["status"]), not row["binary"], row["binary"], row["id"])) for key in sorted(groups)]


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
             f"{metrics['cves']['distinct']} CVEs match {len({(row['library'], row['version']) for row in rows})} library versions. "
             "The table below has one row per CVE and library version. `vulnerabilities.jsonl` has one per binary.", "",
             "| Best result | CVEs per library version | Results per binary |", "|---|---:|---:|"]
    groups = sorted(grouped(rows), key=lambda group: rank(group[0]))
    best = Counter(group[0]["status"] for group in groups)
    lines += [f"| {LABELS[name]} | {best[name]} | {metrics['statuses'][name]} |" for name in STATUSES if metrics["statuses"][name]]
    lines += ["", "## Results", ""]
    if not rows:
        lines += ["No known vulnerability matched. Read the gaps below before you take this as good news.", ""]
    for status in STATUSES:
        chosen = [group for group in groups if group[0]["status"] == status and group[0]["binary"]]
        if not chosen:
            continue
        lines += [f"### {LABELS[status]}", "", *_HEADER]
        lines += map(_line, chosen[:_MAX_ROWS])
        if len(chosen) > _MAX_ROWS:
            lines += ["", f"{len(chosen) - _MAX_ROWS} more are in `vulnerabilities.jsonl`."]
        lines.append("")
        if status in (ATTACKER, UNPROVEN, TRUSTED):
            lines += _paths(row for group in chosen for row in group)
    if compiled := [group for group in groups if not group[0]["binary"]]:
        lines += ["### Compiled, but in no checked binary", "", *_HEADER, *map(_line, compiled[:_MAX_ROWS]), ""]
        if len(compiled) > _MAX_ROWS:
            lines += [f"{len(compiled) - _MAX_ROWS} more are in `vulnerabilities.jsonl`.", ""]
    if reasons := metrics["unknown_reasons"]:
        lines += ["## Why reachability is unknown", "", "| Reason | Results | What would answer it |", "|---|---:|---|"]
        lines += [f"| {REASONS[name][0]} | {count} | {REASONS[name][1]} |" for name, count in sorted(reasons.items(), key=lambda item: (-item[1], item[0]))]
        lines.append("")
    if steps := _open_steps(rows):
        lines += ["Steps that a person can confirm. Each holds back the results in its line:", "", "| From | To | Binary | Results | CVEs |", "|---|---|---|---:|---:|"]
        lines += [f"| {cell(start)} | {cell(end)} | {cell(binary)} | {len(held)} | {len({row['cve_id'] for row in held})} |"
                  for (start, end, binary), held in steps[:_LISTED_STEPS]]
        lines.append("")
    if reasons := metrics["function_unknown_reasons"]:
        lines += ["No vulnerable function is known because", ""]
        lines += [f"- {FUNCTION_REASONS.get(name) or name.replace('_', ' ')}: {count}" for name, count in sorted(reasons.items(), key=lambda item: (-item[1], item[0]))]
        lines.append("")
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


_HEADER = ("| CVE | CVSS | EPSS | KEV | Library | Version is | Binaries | Confidence | Why |", "|---|---:|---:|---|---|---|---|---|---|")


def _line(group: Sequence[Mapping[str, Any]]) -> str:
    """One CVE of one library version. The first row has the best result; its reason is shown."""
    row = group[0]
    score = row["score"]
    here = [item["binary"] for item in group if item["binary"] and item["status"] == row["status"]]
    listed = ", ".join(here[:_LISTED_BINARIES]) + (f" and {len(here) - _LISTED_BINARIES} more" if len(here) > _LISTED_BINARIES else "")
    others = sum(bool(item["binary"]) for item in group) - len(here)
    if others:
        listed += f" ({others} more with a lower result)"
    return "| " + " | ".join(cell(value) for value in (
        row["cve_id"], score["cvss_base"] if score["cvss_base"] is not None else "?", (score["epss"] or {}).get("score", "?"),
        "yes" if (score["kev"] or {}).get("listed") else "", f"{row['library']} {row['version']}", row["version_state"].replace("_", " "),
        listed or "none checked", row["confidence"], row["reason"])) + " |"


def _open_steps(rows: Iterable[Mapping]) -> list[tuple[tuple[str, str, str], list[Mapping]]]:
    """Unproven steps that are the only one on their path, those that hold back most results first."""
    held: dict[tuple[str, str, str], list[Mapping]] = {}
    for row in rows:
        if len(steps := row.get("open_steps", ())) == 1:
            held.setdefault((steps[0]["from"], steps[0]["to"], steps[0]["binary"]), []).append(row)
    return sorted(held.items(), key=lambda item: (-len(item[1]), item[0]))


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
