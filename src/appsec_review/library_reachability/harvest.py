"""Known CVEs for one library version, from the synchronised feeds on disk. Never online, never silently empty."""
from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
import json
from pathlib import Path
import re
import sqlite3

from appsec_review.jobs.job_dependency_intelligence.native_advisories import (
    RANGE_COLUMNS, STATUS_AFFECTED, STATUS_UNKNOWN, compare_versions, confidence_of, evaluate_row)

from .inventory import Signature

FEEDS = {"cve-bin-tool": "cve.db", "nvd": "index/nvd.sqlite", "osv": "index/osv.sqlite", "epss": "index/epss.sqlite", "kev": "index/kev.sqlite"}
_WHAT_IS_LOST = {"cve-bin-tool": "no CVE can be matched to a version", "nvd": "full descriptions and vectors are missing",
                 "osv": "advisory symbols and fix commits are missing", "epss": "no exploitation probability",
                 "kev": "known exploitation can't be told"}
_COLUMNS = ("cve_number", "vendor", "product", "version", *RANGE_COLUMNS)


@dataclass(slots=True)
class Feeds:
    """Open feeds with their identity. ``gaps`` names each one that is missing."""
    stores: dict[str, sqlite3.Connection] = field(default_factory=dict)
    provenance: dict[str, dict] = field(default_factory=dict)
    gaps: list[dict] = field(default_factory=list)

    def close(self) -> None:
        for store in self.stores.values():
            store.close()

    def rows(self, feed: str, sql: str, values: Sequence[object]) -> list[sqlite3.Row]:
        store = self.stores.get(feed)
        if store is None:
            return []
        try:
            return store.execute(sql, values).fetchall()
        except sqlite3.DatabaseError as exc:
            if not any(row["feed"] == feed and row["reason"].startswith("unreadable") for row in self.gaps):
                self.gaps.append({"feed": feed, "reason": f"unreadable: {exc}"[:160], "effect": _WHAT_IS_LOST[feed]})
            return []


def snapshots(feeds_root: Path) -> dict[str, dict]:
    """Current snapshot of each feed: directory and pointer."""
    found = {}
    for feed in FEEDS:
        pointer = feeds_root / feed / "current.json"
        try:
            document = json.loads(pointer.read_text(encoding="utf-8"))
            directory = feeds_root / feed / "snapshots" / str(document["snapshot_id"])
        except (OSError, ValueError, KeyError):
            continue
        found[feed] = {"directory": directory, "snapshot_id": document["snapshot_id"], "published_at": document.get("published_at"),
                       "manifest_sha256": document.get("manifest_sha256")}
    return found


def open_feeds(chosen: Mapping[str, Mapping]) -> Feeds:
    feeds = Feeds()
    for feed, relative in FEEDS.items():
        entry = chosen.get(feed)
        path = Path(entry["directory"]) / relative if entry else None
        if path is None or not path.is_file():
            feeds.gaps.append({"feed": feed, "reason": "feed is not on this machine", "effect": _WHAT_IS_LOST[feed]})
            continue
        store = sqlite3.connect(f"file:{path}?mode=ro&immutable=1", uri=True)
        store.row_factory = sqlite3.Row
        feeds.stores[feed] = store
        feeds.provenance[feed] = {"feed": feed, "snapshot_id": entry.get("snapshot_id"), "date": entry.get("published_at"),
                                  "manifest_sha256": entry.get("manifest_sha256")}
    return feeds


def _products(library: str, signature: Signature | None) -> list[tuple[str | None, str]]:
    if signature is not None and signature.cpe:
        return list(signature.cpe)
    return [(None, library)]


def _range_rows(feeds: Feeds, library: str, signature: Signature | None) -> list[sqlite3.Row]:
    found = []
    for vendor, product in _products(library, signature):
        sql = f"SELECT {', '.join(_COLUMNS)} FROM cve_range WHERE product=? COLLATE NOCASE"
        rows = feeds.rows("cve-bin-tool", sql, (product,))
        if vendor is None:
            rows = [row for row in rows if confidence_of(str(row["vendor"]), str(row["product"])) == "canonical"]
        else:
            rows = [row for row in rows if str(row["vendor"]).casefold() == vendor.casefold()]
        found.extend(rows)
    return found


def harvest(feeds: Feeds, library: str, version: str, signature: Signature | None) -> dict:
    """Affected, undecided and already fixed CVEs of ``library`` at ``version``."""
    rows = _range_rows(feeds, library, signature)
    if not version:
        return {"affected": [], "undecided": [], "fixed": [], "candidates": len({row["cve_number"] for row in rows}), "ranges": len(rows)}
    grouped: dict[str, list[dict]] = {}
    lettered = signature is not None and signature.letter_versions
    release = _numbered(version) if lettered else version
    for row in map(dict, rows):
        row["shown"] = {name: row[name] for name in ("version", *RANGE_COLUMNS) if row[name] and row[name] != "*"}
        if lettered:
            row.update({name: _numbered(str(row[name])) for name in row["shown"]})
        grouped.setdefault(str(row["cve_number"]), []).append(row)
    affected, undecided, fixed = [], [], []
    for cve, ranges in sorted(grouped.items()):
        decisions = [(evaluate_row(release, row), row) for row in ranges]
        hit = next((row for (status, _reasons), row in decisions if status == STATUS_AFFECTED), None)
        if hit is not None:
            affected.append({"cve_id": cve, "vendor": hit["vendor"], "product": hit["product"],
                             "range": hit["shown"], "fixed_in": hit["shown"].get("versionEndExcluding")})
        elif any(status == STATUS_UNKNOWN for (status, _reasons), _row in decisions):
            reasons = sorted({reason for (_status, items), _row in decisions for reason in items})
            undecided.append({"cve_id": cve, "reasons": reasons[:4]})
        elif all(_before(row, release) for row in ranges):
            fixed.append(cve)
    return {"affected": affected, "undecided": undecided, "fixed": fixed, "candidates": len(grouped), "ranges": len(rows)}


def _numbered(version: str) -> str:
    """``1.0.2k`` is the eleventh patch of 1.0.2: ``1.0.2.11``. Only for libraries that number patches with letters."""
    match = re.fullmatch(r"(\d+(?:\.\d+)*)(z*)([a-z])", version)
    if match is None:
        return version
    return f"{match.group(1)}.{26 * len(match.group(2)) + ord(match.group(3)) - 96}"


def _before(row: Mapping, version: str) -> bool:
    """The whole range ends below ``version``."""
    for name, orders in (("versionEndExcluding", (0, 1)), ("versionEndIncluding", (1,)), ("version", (1,))):
        bound = row[name]
        if bound and bound not in ("*", "-"):
            return compare_versions(version, str(bound)) in orders
    return False


def details(feeds: Feeds, cves: Iterable[str]) -> dict[str, dict]:
    """Description, CVSS, weaknesses, EPSS, KEV, OSV symbols and fix references by CVE."""
    found = {}
    for cve in sorted(set(cves)):
        entry: dict = {"cve_id": cve, "description": "", "cvss": None, "weaknesses": [], "epss": None, "kev": None,
                       "osv_symbols": [], "fix_commits": [], "published": None}
        for row in feeds.rows("nvd", "SELECT published,description_en,weaknesses_json FROM cve WHERE cve_id=?", (cve,)):
            entry.update(description=row["description_en"] or "", published=row["published"])
            entry["weaknesses"] = _weaknesses(row["weaknesses_json"])
        scores = [dict(row) for row in feeds.rows("nvd", "SELECT family,version,vector,base_score,base_severity FROM cvss WHERE cve_id=?", (cve,))]
        if scores:
            best = max(scores, key=lambda row: (str(row["version"]), float(row["base_score"] or 0)))
            entry["cvss"] = {"version": best["version"], "vector": best["vector"], "base_score": best["base_score"],
                             "severity": best["base_severity"], "source": "nvd"}
        if not entry["description"] or entry["cvss"] is None:
            for row in feeds.rows("cve-bin-tool", "SELECT * FROM cve_severity WHERE cve_number=? LIMIT 1", (cve,)):
                item = dict(row)
                entry["description"] = entry["description"] or item.get("description") or ""
                if entry["cvss"] is None and item.get("score") not in (None, "", "unknown"):
                    entry["cvss"] = {"version": str(item.get("cvss_version") or ""), "vector": item.get("cvss_vector"),
                                     "base_score": float(item["score"]), "severity": item.get("severity"), "source": "cve-bin-tool"}
        for row in feeds.rows("epss", "SELECT epss,percentile,score_date FROM epss WHERE cve_id=?", (cve,)):
            entry["epss"] = {"score": row["epss"], "percentile": row["percentile"], "date": row["score_date"]}
        if "kev" in feeds.stores:
            entry["kev"] = {"listed": False}
        for row in feeds.rows("kev", "SELECT date_added,due_date,known_ransomware_use FROM kev WHERE cve_id=?", (cve,)):
            entry["kev"] = {"listed": True, "date_added": row["date_added"], "ransomware": row["known_ransomware_use"]}
        _osv(feeds, cve, entry)
        found[cve] = entry
    return found


def _weaknesses(text: str | None) -> list[str]:
    try:
        value = json.loads(text or "[]")
    except ValueError:
        return []
    flat = json.dumps(value)
    return sorted({part.split('"')[0] for part in flat.split('"') if part.startswith("CWE-")})


def _osv(feeds: Feeds, cve: str, entry: dict) -> None:
    rows = feeds.rows("osv", "SELECT a.id,a.raw_json FROM alias l JOIN advisory a ON a.id=l.advisory_id WHERE l.alias=? "
                             "UNION SELECT id,raw_json FROM advisory WHERE id=? LIMIT 32", (cve, cve))
    symbols: set[tuple[str, str]] = set()
    commits: set[str] = set()
    for row in rows:
        try:
            document = json.loads(row["raw_json"])
        except ValueError:
            continue
        for item in document.get("affected") or ():
            for part in (item.get("ecosystem_specific"), item.get("database_specific")):
                for symbol in _symbols(part):
                    symbols.add((symbol, row["id"]))
            for span in item.get("ranges") or ():
                if span.get("type") == "GIT":
                    # A "fixed" event that was made from a version number is a release, not the fix.
                    direct = {part["fixed"] for event in (span.get("database_specific") or {}).get("extracted_events") or ()
                              if event.get("source") == "REFERENCES_COMMIT" for part in event.get("range") or () if part.get("fixed")}
                    commits.update(f"{span.get('repo')}@{commit}" for commit in direct)
        commits.update(ref["url"] for ref in document.get("references") or () if "/commit/" in str(ref.get("url")))
    entry["osv_symbols"] = [{"name": name, "advisory": advisory} for name, advisory in sorted(symbols)]
    entry["fix_commits"] = sorted(commits)[:16]


def _symbols(value: object) -> Iterable[str]:
    if isinstance(value, dict):
        for key, item in value.items():
            if key in ("symbols", "functions", "affected_functions", "vulnerable_functions") and isinstance(item, list):
                yield from (str(name) for name in item if isinstance(name, str))
            else:
                yield from _symbols(item)
    elif isinstance(value, list):
        for item in value:
            yield from _symbols(item)
