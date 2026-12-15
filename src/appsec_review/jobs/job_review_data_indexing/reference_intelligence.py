"""Normalized CWE -> ASVS 5.0 / CAPEC / MITRE ATT&CK reference intelligence builder."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Mapping
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import re
import sqlite3
import tomllib
from typing import Any

from appsec_review.indexing.derive import Derived, fact
from appsec_review.indexing.products import (
    ProductContext,
    _feed_database,
    _feed_reference,
    _finish,
    _upstream,
    cwe_attributes,
    cwe_ids,
)
from appsec_review.owasp_workbench.crosswalk import (
    CatalogUnavailable,
    DIRECTORY as CANONICAL_CROSSWALK_DIR,
    MAX_RELEASE_FILE_BYTES,
    Mode,
    RELEASE as CROSSWALK_RELEASE,
    load_crosswalk,
    read_modes,
)
from appsec_review.retrieval.model import RelationKind, RelationRecord

UNNORMALIZED_CAPEC_ATTACK_GAP = (
    "CAPEC and ATT&CK relationships are not normalized by the pinned feed index; only weakness "
    "identities are joined"
)

_ALT_CROSSWALK_DIR = Path("data/reference/standards/owasp") / CROSSWALK_RELEASE
_CAPEC_ID_RE = re.compile(r"^CAPEC-([1-9][0-9]*)$")
_ATTACK_ID_RE = re.compile(r"^T([0-9]{4})(?:\.([0-9]{3}))?$")
_ASVS_ID_RE = re.compile(r"^V([1-9][0-9]*)\.([1-9][0-9]*)\.([1-9][0-9]*)$")
_CWE_ID_RE = re.compile(r"^CWE-([1-9][0-9]*)$")

_MAX_CAPEC_PER_CWE = 16
_MAX_ATTACK_PER_CWE = 16
_MAX_CONTROLS_PER_CWE = 16
_MAX_FAILURE_MODES_PER_CWE = 8


def _capec_sort_key(identifier: str) -> tuple[int, str]:
    match = _CAPEC_ID_RE.match(identifier)
    return (int(match.group(1)) if match else 10**9, identifier)


def _attack_sort_key(identifier: str) -> tuple[int, int, str]:
    match = _ATTACK_ID_RE.match(identifier)
    if not match:
        return (10**9, 10**9, identifier)
    major = int(match.group(1))
    minor = int(match.group(2)) if match.group(2) is not None else -1
    return (major, minor, identifier)


def _asvs_sort_key(identifier: str) -> tuple[int, int, int, str]:
    match = _ASVS_ID_RE.match(identifier)
    if not match:
        return (10**9, 10**9, 10**9, identifier)
    return (int(match.group(1)), int(match.group(2)), int(match.group(3)), identifier)


@dataclass(frozen=True, slots=True)
class CweCrosswalkEntry:
    asvs_controls: tuple[str, ...]
    capec: tuple[str, ...]
    attack: tuple[str, ...]
    failure_modes: tuple[dict[str, Any], ...]


@dataclass(frozen=True, slots=True)
class OwaspMitreCrosswalk:
    release: str
    modes_sha256: str
    projection_sha256: str
    by_cwe: Mapping[str, CweCrosswalkEntry]
    capec_stix: Mapping[str, str]
    attack_stix: Mapping[str, str]

    @property
    def has_capec_or_attack(self) -> bool:
        return bool(self.capec_stix or self.attack_stix or any(
            entry.capec or entry.attack for entry in self.by_cwe.values()
        ))

    def pin_identity(self) -> dict[str, str]:
        return {
            "release": self.release,
            "modes_sha256": self.modes_sha256,
            "projection_sha256": self.projection_sha256,
        }


_CROSSWALK_CACHE: dict[tuple[Any, ...], OwaspMitreCrosswalk | None] = {}


def _stat_sig(path: Path) -> tuple[int, int] | None:
    try:
        st = path.stat()
    except OSError:
        return None
    return (st.st_mtime_ns, st.st_size)


def _build_crosswalk_index(
    *,
    release: str,
    modes_sha256: str,
    projection_sha256: str,
    modes: Mapping[str, Mode],
    mitre_data: Mapping[str, Any],
) -> OwaspMitreCrosswalk | None:
    weaknesses = mitre_data.get("weaknesses")
    patterns = mitre_data.get("patterns")
    techniques = mitre_data.get("techniques")
    if (
        mitre_data.get("schema") != "appsec-review/control-crosswalk-mitre/1"
        or not isinstance(weaknesses, Mapping)
        or not isinstance(patterns, Mapping)
        or not isinstance(techniques, Mapping)
    ):
        return None

    capec_stix: dict[str, str] = {}
    capecs_by_cwe: defaultdict[str, set[str]] = defaultdict(set)
    attacks_by_capec: defaultdict[str, set[str]] = defaultdict(set)

    for cwe, capec_list in weaknesses.items():
        if isinstance(cwe, str) and _CWE_ID_RE.match(cwe) and isinstance(capec_list, list):
            for capec in capec_list:
                if isinstance(capec, str) and _CAPEC_ID_RE.match(capec):
                    capecs_by_cwe[cwe].add(capec)

    for capec, pat in patterns.items():
        if not (isinstance(capec, str) and _CAPEC_ID_RE.match(capec) and isinstance(pat, Mapping)):
            continue
        stix_id = pat.get("stix_id")
        if isinstance(stix_id, str) and stix_id:
            capec_stix[capec] = stix_id
        for cwe in pat.get("cwe") or ():
            if isinstance(cwe, str) and _CWE_ID_RE.match(cwe):
                capecs_by_cwe[cwe].add(capec)
        for tech in pat.get("attack") or ():
            if isinstance(tech, str) and _ATTACK_ID_RE.match(tech):
                attacks_by_capec[capec].add(tech)

    attack_stix = {
        tech: stix_id
        for tech, stix_id in techniques.items()
        if isinstance(tech, str) and _ATTACK_ID_RE.match(tech) and isinstance(stix_id, str) and stix_id
    }

    modes_by_cwe: defaultdict[str, list[tuple[str, Mode]]] = defaultdict(list)
    for mode_id, mode in sorted(modes.items()):
        modes_by_cwe[mode.cwe].append((mode_id, mode))

    all_cwes = sorted(set(modes_by_cwe) | set(capecs_by_cwe), key=lambda value: int(value.split("-", 1)[1]))
    by_cwe: dict[str, CweCrosswalkEntry] = {}
    for cwe in all_cwes:
        ordered_capecs = tuple(sorted(capecs_by_cwe.get(cwe, ()), key=_capec_sort_key))
        ordered_attacks = tuple(
            sorted(
                {tech for capec in ordered_capecs for tech in attacks_by_capec.get(capec, ())},
                key=_attack_sort_key,
            )
        )
        controls_set: set[str] = set()
        fm_rows: list[dict[str, Any]] = []
        for mode_id, mode in modes_by_cwe.get(cwe, ()):
            mode_controls = sorted(mode.controls, key=_asvs_sort_key)
            controls_set.update(mode_controls)
            fm_rows.append({
                "failure_mode": mode_id,
                "label": mode.label,
                "asvs_controls": mode_controls[:_MAX_CONTROLS_PER_CWE],
                "capec": list(ordered_capecs[:_MAX_CAPEC_PER_CWE]),
                "attack": list(ordered_attacks[:_MAX_ATTACK_PER_CWE]),
            })
        ordered_controls = tuple(sorted(controls_set, key=_asvs_sort_key))
        by_cwe[cwe] = CweCrosswalkEntry(
            asvs_controls=ordered_controls,
            capec=ordered_capecs,
            attack=ordered_attacks,
            failure_modes=tuple(fm_rows[:_MAX_FAILURE_MODES_PER_CWE]),
        )

    cw = OwaspMitreCrosswalk(
        release=release,
        modes_sha256=modes_sha256,
        projection_sha256=projection_sha256,
        by_cwe=by_cwe,
        capec_stix=capec_stix,
        attack_stix=attack_stix,
    )
    return cw if cw.has_capec_or_attack else None


def _load_directory_fallback(directory: Path) -> OwaspMitreCrosswalk | None:
    modes_path = directory / "modes.tsv"
    mitre_path = directory / "mitre.json"
    release_path = directory / "release.toml"
    if not (modes_path.is_file() and mitre_path.is_file()):
        return None
    try:
        modes_bytes = modes_path.read_bytes()
        mitre_bytes = mitre_path.read_bytes()
        if len(modes_bytes) > MAX_RELEASE_FILE_BYTES or len(mitre_bytes) > MAX_RELEASE_FILE_BYTES:
            return None
        modes_sha = hashlib.sha256(modes_bytes).hexdigest()
        proj_sha = hashlib.sha256(mitre_bytes).hexdigest()
        release_name = CROSSWALK_RELEASE
        if release_path.is_file():
            rel_bytes = release_path.read_bytes()
            if len(rel_bytes) > MAX_RELEASE_FILE_BYTES:
                return None
            rel_doc = tomllib.loads(rel_bytes.decode("utf-8"))
            if rel_doc.get("schema") != "appsec-review/control-crosswalk/1":
                return None
            release_name = str(rel_doc.get("release") or CROSSWALK_RELEASE)
            if rel_doc.get("modes_sha256") != modes_sha or rel_doc.get("projection_sha256") != proj_sha:
                return None
        modes = read_modes(modes_bytes)
        mitre_data = json.loads(mitre_bytes.decode("utf-8"))
    except (OSError, ValueError, KeyError, TypeError):
        return None
    return _build_crosswalk_index(
        release=release_name,
        modes_sha256=modes_sha,
        projection_sha256=proj_sha,
        modes=modes,
        mitre_data=mitre_data,
    )


def load_owasp_mitre_crosswalk(repository_root: Path | None) -> OwaspMitreCrosswalk | None:
    """Load and pin-verify the repository's OWASP ASVS 5.0.0-r2 CWE/CAPEC/ATT&CK crosswalk when present."""
    if repository_root is None:
        return None
    root = Path(repository_root).resolve()
    canonical_dir = root / CANONICAL_CROSSWALK_DIR
    alt_dir = root / _ALT_CROSSWALK_DIR
    cache_key = (
        str(root),
        _stat_sig(canonical_dir / "release.toml"),
        _stat_sig(canonical_dir / "modes.tsv"),
        _stat_sig(canonical_dir / "mitre.json"),
        _stat_sig(alt_dir / "release.toml"),
        _stat_sig(alt_dir / "modes.tsv"),
        _stat_sig(alt_dir / "mitre.json"),
    )
    if cache_key in _CROSSWALK_CACHE:
        return _CROSSWALK_CACHE[cache_key]

    loaded: OwaspMitreCrosswalk | None = None
    try:
        book = load_crosswalk(root)
        mitre_bytes = (canonical_dir / "mitre.json").read_bytes()
        mitre_data = json.loads(mitre_bytes.decode("utf-8"))
        loaded = _build_crosswalk_index(
            release=CROSSWALK_RELEASE,
            modes_sha256=str(book.pins["project_modes"]["sha256"]),
            projection_sha256=str(book.pins["mitre_projection"]["sha256"]),
            modes=book.modes,
            mitre_data=mitre_data,
        )
    except (CatalogUnavailable, FileNotFoundError, OSError, ValueError, KeyError):
        loaded = _load_directory_fallback(canonical_dir) or _load_directory_fallback(alt_dir)

    _CROSSWALK_CACHE[cache_key] = loaded
    return loaded


def _load_feed_capec_attack_supplements(
    database: sqlite3.Connection,
    target_cwes: set[str],
) -> tuple[dict[str, set[str]], dict[str, set[str]], dict[str, str], dict[str, str]]:
    """Extract CWE -> CAPEC -> ATT&CK links and human-readable names from pinned mitre.sqlite."""
    capec_by_cwe: defaultdict[str, set[str]] = defaultdict(set)
    attack_by_capec: defaultdict[str, set[str]] = defaultdict(set)
    capec_names: dict[str, str] = {}
    attack_names: dict[str, str] = {}

    if not target_cwes:
        return capec_by_cwe, attack_by_capec, capec_names, attack_names

    try:
        rows = database.execute(
            "SELECT external_id, name, raw_json FROM entry "
            "WHERE source = 'capec' AND object_type = 'attack-pattern'"
        ).fetchall()
    except sqlite3.Error:
        return capec_by_cwe, attack_by_capec, capec_names, attack_names

    for row in rows:
        cid = str(row["external_id"] or "")
        if not _CAPEC_ID_RE.match(cid):
            continue
        if isinstance(row["name"], str) and row["name"]:
            capec_names[cid] = row["name"][:256]
        raw = row["raw_json"]
        if not isinstance(raw, str) or not raw:
            continue
        try:
            doc = json.loads(raw)
        except ValueError:
            continue
        refs = doc.get("external_references") if isinstance(doc, Mapping) else None
        if not isinstance(refs, list):
            continue
        row_cwes: set[str] = set()
        row_attacks: set[str] = set()
        for ref in refs:
            if not isinstance(ref, Mapping):
                continue
            ext_id = ref.get("external_id")
            src_name = ref.get("source_name")
            if src_name == "cwe" and isinstance(ext_id, str) and ext_id in target_cwes:
                row_cwes.add(ext_id)
            elif src_name == "ATTACK" and isinstance(ext_id, str) and _ATTACK_ID_RE.match(ext_id):
                row_attacks.add(ext_id)
        if row_cwes:
            for cwe in row_cwes:
                capec_by_cwe[cwe].add(cid)
            if row_attacks:
                attack_by_capec[cid].update(row_attacks)

    return capec_by_cwe, attack_by_capec, capec_names, attack_names


def _lookup_entry_names(
    database: sqlite3.Connection | None,
    source: str,
    external_ids: set[str],
) -> dict[str, str]:
    if database is None or not external_ids:
        return {}
    ordered = sorted(external_ids)
    placeholders = ",".join("?" for _ in ordered)
    out: dict[str, str] = {}
    try:
        for row in database.execute(
            f"SELECT external_id, name FROM entry WHERE source = ? AND external_id IN ({placeholders})",
            [source, *ordered],
        ):
            if isinstance(row["external_id"], str) and isinstance(row["name"], str) and row["name"]:
                out[row["external_id"]] = row["name"][:256]
    except sqlite3.Error:
        return {}
    return out


def build_reference_intelligence(
    context: ProductContext,
    selected: tuple[Mapping[str, Any], ...],
    *,
    crosswalk: OwaspMitreCrosswalk | None = None,
) -> Derived:
    """Build qs-reference_intelligence facts with normalized ASVS 5.0 / CAPEC / ATT&CK links."""
    derived, shards, name = Derived(), context.shards, "reference_intelligence"
    if not selected:
        return _finish(
            derived,
            name,
            unavailable=(
                "reference intelligence is unavailable: no accepted observation "
                "shards carry weakness or advisory identities"
            ),
        )
    grouped: dict[str, dict[str, Any]] = {}
    for row in shards.entities(selected, kinds=("tool_observation",)):
        for cwe in cwe_ids(row["payload"]):
            entry = grouped.setdefault(cwe, {"observations": [], "tools": set(), "rules": set()})
            entry["observations"].append(row["identity"])
            entry["tools"].add(
                str(row["payload"].get("tool_id") or row["payload"].get("producer") or row["shard_id"])
            )
            entry["rules"].add(row["name"])

    database, feed_gap = _feed_database(context, "mitre", "index/mitre.sqlite")
    feed = _feed_reference(context, "mitre")
    if not grouped and database is None:
        return _finish(
            derived,
            name,
            unavailable=f"reference intelligence is unavailable: accepted observations carry no CWE identity and {feed_gap}",
        )

    ordered_cwes = sorted(grouped, key=lambda value: int(value.split("-")[1]))[: context.max_facts]
    target_cwe_set = set(ordered_cwes)

    try:
        feed_capec_by_cwe: dict[str, set[str]] = {}
        feed_attack_by_capec: dict[str, set[str]] = {}
        capec_names: dict[str, str] = {}
        attack_names: dict[str, str] = {}

        if database is not None and crosswalk is not None:
            feed_capec_by_cwe, feed_attack_by_capec, capec_names, _ = _load_feed_capec_attack_supplements(
                database, target_cwe_set
            )
            needed_capecs: set[str] = set()
            needed_attacks: set[str] = set()
            for cwe in ordered_cwes:
                cw_entry = crosswalk.by_cwe.get(cwe)
                if cw_entry is not None:
                    needed_capecs.update(cw_entry.capec[:_MAX_CAPEC_PER_CWE])
                    needed_attacks.update(cw_entry.attack[:_MAX_ATTACK_PER_CWE])
                for cid in feed_capec_by_cwe.get(cwe, ()):
                    needed_capecs.add(cid)
                    needed_attacks.update(feed_attack_by_capec.get(cid, ()))
            missing_capecs = needed_capecs - set(capec_names)
            if missing_capecs:
                capec_names.update(_lookup_entry_names(database, "capec", missing_capecs))
            if needed_attacks:
                attack_names.update(_lookup_entry_names(database, "enterprise_attack", needed_attacks))

        stale_feed_reported = False
        for cwe in ordered_cwes:
            entry = grouped[cwe]
            gaps: list[str] = []
            weakness: dict[str, Any] = {"feed": feed, "known": None}
            if database is None:
                gaps.append(f"feed_unavailable: {feed_gap}")
            else:
                record = database.execute(
                    "SELECT source, object_type, name, modified, raw_json FROM entry "
                    "WHERE external_id = ? ORDER BY source LIMIT 1",
                    (cwe,),
                ).fetchone()
                if record is None:
                    weakness["known"] = False
                    gaps.append("identity_mismatch: weakness is not present in the pinned MITRE snapshot")
                else:
                    weakness.update({
                        "known": True,
                        "name": str(record["name"] or "")[:256],
                        "source": record["source"],
                        "object_type": record["object_type"],
                        "modified": record["modified"],
                        "abstraction": cwe_attributes(record["raw_json"]).get("abstraction"),
                    })
                if feed.get("stale"):
                    stale_msg = "stale_feed: the pinned MITRE snapshot is older than the configured freshness bound"
                    gaps.append(stale_msg)
                    stale_feed_reported = True

            cw_entry = crosswalk.by_cwe.get(cwe) if crosswalk is not None else None
            merged_capecs: set[str] = set(cw_entry.capec) if cw_entry is not None else set()
            merged_attacks: set[str] = set(cw_entry.attack) if cw_entry is not None else set()
            if crosswalk is not None and cwe in feed_capec_by_cwe:
                merged_capecs.update(feed_capec_by_cwe[cwe])
                for cid in feed_capec_by_cwe[cwe]:
                    merged_attacks.update(feed_attack_by_capec.get(cid, ()))

            capec_list = sorted(merged_capecs, key=_capec_sort_key)[:_MAX_CAPEC_PER_CWE]
            attack_list = sorted(merged_attacks, key=_attack_sort_key)[:_MAX_ATTACK_PER_CWE]
            asvs_controls = list(cw_entry.asvs_controls[:_MAX_CONTROLS_PER_CWE]) if cw_entry is not None else []
            failure_modes = list(cw_entry.failure_modes[:_MAX_FAILURE_MODES_PER_CWE]) if cw_entry is not None else []

            capec_details = [
                {
                    "id": cid,
                    **(
                        {"stix_id": crosswalk.capec_stix[cid]}
                        if crosswalk is not None and cid in crosswalk.capec_stix
                        else {}
                    ),
                    **({"name": capec_names[cid]} if cid in capec_names else {}),
                }
                for cid in capec_list
            ]
            attack_details = [
                {
                    "id": tid,
                    **(
                        {"stix_id": crosswalk.attack_stix[tid]}
                        if crosswalk is not None and tid in crosswalk.attack_stix
                        else {}
                    ),
                    **({"name": attack_names[tid]} if tid in attack_names else {}),
                }
                for tid in attack_list
            ]

            observations = sorted(set(entry["observations"]))
            basis = (
                "CWE identities published in accepted observation rule metadata joined to the pinned MITRE "
                "snapshot and OWASP ASVS 5.0.0-r2 CWE/CAPEC/ATT&CK crosswalk"
                if crosswalk is not None
                else "CWE identities published in accepted observation rule metadata joined to the pinned MITRE "
                     "snapshot by exact external id"
            )
            text_tokens = [
                f"reference intelligence {cwe}",
                str(weakness.get("name") or ""),
                *capec_list,
                *attack_list,
                *asvs_controls,
            ]
            search_text = " ".join(tok for tok in text_tokens if tok)

            result_payload: dict[str, Any] = {
                "weakness_id": cwe,
                "weakness": weakness,
                "observation_count": len(observations),
                "observations": observations[:8],
                "tools": sorted(entry["tools"])[:10],
                "rules": sorted(entry["rules"])[:10],
                "capec": capec_list,
                "attack": attack_list,
                "asvs_controls": asvs_controls,
                "failure_modes": failure_modes,
                "capec_details": capec_details,
                "attack_details": attack_details,
                "crosswalk": crosswalk.pin_identity() if crosswalk is not None else None,
            }

            record_fact = fact(
                context.snapshot,
                name,
                context.rule_version,
                {"weakness": cwe},
                name=cwe,
                text=search_text,
                status="partial" if gaps else "complete",
                gaps=gaps,
                basis=basis,
                upstream=_upstream(selected),
                result=result_payload,
            )
            derived.entities.append(record_fact)
            for observation in observations[:8]:
                derived.relations.append(
                    RelationRecord(
                        RelationKind.DERIVED_FROM,
                        record_fact.identity.value,
                        observation,
                        True,
                        1.0,
                        None,
                        {"query_set": name},
                    )
                )
        if stale_feed_reported:
            derived.gap("stale_feed: the pinned MITRE snapshot is older than the configured freshness bound")
    finally:
        if database is not None:
            database.close()

    if database is None:
        derived.gap(f"feed_unavailable: {feed_gap}")
    if crosswalk is None:
        derived.gap(UNNORMALIZED_CAPEC_ATTACK_GAP)
    return _finish(derived, name)


__all__ = [
    "CweCrosswalkEntry",
    "OwaspMitreCrosswalk",
    "UNNORMALIZED_CAPEC_ATTACK_GAP",
    "build_reference_intelligence",
    "load_owasp_mitre_crosswalk",
]
