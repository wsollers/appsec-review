"""Release-owned reference paths. No run, target, tool observation or assessment input."""

from __future__ import annotations

from collections import defaultdict
from copy import deepcopy
import csv
from dataclasses import dataclass
from functools import lru_cache
import hashlib
import io
import json
from pathlib import Path
import re
import tomllib
from typing import Any

from .standards import StandardCatalog, load_catalog


ROOT = Path(__file__).resolve().parents[3]
RELEASE = "asvs-5.0.0-r2"
DIRECTORY = Path("data/reference/owasp/crosswalk") / RELEASE
FORWARD_ID_PATTERN = r"V[1-9][0-9]*\.[1-9][0-9]*\.[1-9][0-9]*"
REVERSE_ID_PATTERN = r"(?:FM-[A-Z0-9]+(?:-[A-Z0-9]+)*|(?:CWE|CAPEC)-[1-9][0-9]*|T[0-9]{4}(?:\.[0-9]{3})?)"
NOT_REVIEWED = "not_yet_reviewed"
NO_MAPPING = "reviewed_no_supported_mapping"
UNAVAILABLE = "required_catalog_unavailable"
CATALOGS = ("cwe", "capec", "enterprise_attack")
MAX_RELEASE_FILE_BYTES = 1024 * 1024


class CatalogUnavailable(FileNotFoundError):
    def __init__(self, source: str):
        self.source = source
        super().__init__(f"Required crosswalk source unavailable: {source}")


def _read(path: Path, source: str, expected_hash: str | None = None) -> bytes:
    try:
        with path.open("rb") as stream:
            payload = stream.read(MAX_RELEASE_FILE_BYTES + 1)
    except FileNotFoundError as exc:
        raise CatalogUnavailable(source) from exc
    if len(payload) > MAX_RELEASE_FILE_BYTES:
        raise ValueError(f"{source} exceeds crosswalk release byte bound")
    if expected_hash is not None and hashlib.sha256(payload).hexdigest() != expected_hash:
        raise ValueError(f"{source} crosswalk pin mismatch")
    return payload


@dataclass(frozen=True)
class Mode:
    label: str
    cwe: str
    controls: tuple[str, ...]


def read_modes(payload: bytes) -> dict[str, Mode]:
    reader = csv.DictReader(io.StringIO(payload.decode()), delimiter="\t")
    if reader.fieldnames != ["mode_id", "label", "cwe", "controls"]:
        raise ValueError("Invalid crosswalk mode columns")
    result = {}
    for row in reader:
        key, label, cwe = row["mode_id"], row["label"], row["cwe"]
        controls = tuple(row["controls"].split())
        if (None in row or not re.fullmatch(r"FM-[A-Z0-9]+(?:-[A-Z0-9]+)*", key)
                or key in result or len(key) > 128 or not 1 <= len(label.strip()) <= 80
                or not re.fullmatch(r"CWE-[1-9][0-9]*", cwe) or not controls
                or len(set(controls)) != len(controls)
                or any(not re.fullmatch(FORWARD_ID_PATTERN, control) for control in controls)):
            raise ValueError(f"Invalid or duplicate crosswalk mode: {key}")
        result[key] = Mode(label, cwe, controls)
    return result


@dataclass
class Crosswalk:
    pins: dict[str, Any]
    modes: dict[str, Mode]
    dispositions: dict[str, str]
    missing: dict[str, str]
    paths: dict[str, list[tuple[str, ...]]]
    witnesses: dict[tuple[str, str], list[str]]
    records: dict[str, dict[str, str]]

    def result(self, path: tuple[str, ...]) -> dict[str, Any]:
        mode = path[1]
        types = ("can_fail_as", "classified_as", "related_attack_pattern", "references_technique")
        edges = []
        for i, (start, end) in enumerate(zip(path, path[1:])):
            if i == 0:
                sources = [f"{mode}.controls[{start}]"]
            elif i == 1:
                sources = [f"{mode}.cwe"]
            else:
                sources = list(self.witnesses[start, end])
            edges.append({
                "from": start, "type": types[i], "to": end,
                "basis": "project_judgment" if i < 2 else "upstream",
                "source_refs": sources,
            })
        return {"failure_mode_label": self.modes[mode].label, "edges": edges}


@dataclass(frozen=True)
class ModeRelease:
    manifest: dict[str, Any]
    sha256: str
    catalog: StandardCatalog
    modes: dict[str, Mode]
    dispositions: dict[str, str]


def load_mode_release(root: Path, *, expected_sha256: str | None = None) -> ModeRelease:
    """Read the pinned ASVS inventory and its direct failure-mode edges, without expanding MITRE paths."""
    directory = root / DIRECTORY
    metadata = _read(directory / "release.toml", "release", expected_sha256)
    release = tomllib.loads(metadata.decode())
    if release["schema"] != "appsec-review/control-crosswalk/1" or release["release"] != RELEASE:
        raise ValueError("Invalid crosswalk release identity")
    if set(release["catalogs"]) != set(CATALOGS):
        raise ValueError("Invalid crosswalk catalog set")
    asvs = release["asvs"]
    catalog_path = root / asvs["catalog_path"]
    if not catalog_path.is_file():
        raise CatalogUnavailable("asvs")
    if catalog_path.stat().st_size > MAX_RELEASE_FILE_BYTES:
        raise ValueError("ASVS exceeds crosswalk release byte bound")
    catalog = load_catalog(root, "ASVS", asvs)
    if catalog.fixture:
        raise ValueError("Crosswalk requires the full ASVS inventory")
    modes = read_modes(_read(directory / "modes.tsv", "project_modes", release["modes_sha256"]))
    statuses = {ctrl: "mapped" for mode in modes.values() for ctrl in mode.controls}
    dispositions = release["dispositions"]
    if set(dispositions) != {NO_MAPPING, NOT_REVIEWED, UNAVAILABLE}:
        raise ValueError("Invalid crosswalk disposition set")
    missing = dispositions[UNAVAILABLE]
    if not isinstance(missing, dict) or set(missing.values()) - set(CATALOGS):
        raise ValueError("An unavailable disposition must name the required catalog")
    for status, ids in dispositions.items():
        for ctrl in ids:
            if ctrl in statuses:
                raise ValueError(f"Conflicting crosswalk disposition: {ctrl}")
            statuses[ctrl] = status
    inventory = {row["id"] for row in catalog.records}
    if set(statuses) != inventory:
        raise ValueError(f"Crosswalk inventory mismatch: {sorted(set(statuses) ^ inventory)}")
    return ModeRelease(release, hashlib.sha256(metadata).hexdigest(), catalog, modes, statuses)


def load_crosswalk(root: Path) -> Crosswalk:
    book = load_mode_release(root)
    release, modes = book.manifest, book.modes
    data = json.loads(_read(root / DIRECTORY / "mitre.json", "mitre_projection", release["projection_sha256"]))
    if (data["schema"] != "appsec-review/control-crosswalk-mitre/1"
            or data["catalogs"] != release["catalogs"]
            or set(data["weaknesses"]) != {mode.cwe for mode in modes.values()}):
        raise ValueError("Crosswalk MITRE projection is for a different release or mode set")

    records = {r["id"]: {"catalog": "asvs", "record": r["id"], **r["source"]} for r in book.catalog.records}
    records.update({key: {"catalog": "project_modes", "record": key} for key in modes})
    witnesses: defaultdict[tuple[str, str], list[str]] = defaultdict(list)
    for cwe, capecs in data["weaknesses"].items():
        records[cwe] = {"catalog": "cwe", "record": f"Weakness[@ID='{cwe[4:]}']"}
        for capec in capecs:
            witnesses[cwe, capec].append(f"{cwe}.Related_Attack_Patterns[CAPEC_ID={capec[6:]}]")
    for capec, pattern in data["patterns"].items():
        records[capec] = {"catalog": "capec", "record": pattern["stix_id"]}
        for cwe in pattern["cwe"]:
            witnesses[cwe, capec].append(f"{capec}.external_references[cwe:{cwe}]")
        for tech in pattern["attack"]:
            witnesses[capec, tech].append(f"{capec}.external_references[ATTACK:{tech}]")
    for tech, stix_id in data["techniques"].items():
        records[tech] = {"catalog": "enterprise_attack", "record": stix_id}

    onward: defaultdict[str, list[str]] = defaultdict(list)
    for start, end in witnesses:
        if start not in records or end not in records:
            raise ValueError(f"Unresolved crosswalk edge: {start}, {end}")
        onward[start].append(end)

    paths: defaultdict[str, list[tuple[str, ...]]] = defaultdict(list)

    def index(path: tuple[str, ...]) -> None:
        for key in path:
            paths[key].append(path)

    for key, mode in modes.items():
        for control in mode.controls:
            base = (control, key, mode.cwe)
            index(base)
            for capec in onward[mode.cwe]:
                index((*base, capec))
                for tech in onward[capec]:
                    index((*base, capec, tech))
    for rows in paths.values():
        rows.sort(key=lambda path: (len(path), path))
        if len(rows) > 100001:
            raise ValueError("Crosswalk exceeds addressable page range")
    pins = {
        "release": {"path": (DIRECTORY / "release.toml").as_posix(), "sha256": book.sha256},
        "project_modes": {"path": (DIRECTORY / "modes.tsv").as_posix(), "sha256": release["modes_sha256"]},
        "mitre_projection": {"path": (DIRECTORY / "mitre.json").as_posix(), "sha256": release["projection_sha256"]},
        "asvs": release["asvs"], **release["catalogs"],
    }
    return Crosswalk(pins, modes, book.dispositions, release["dispositions"][UNAVAILABLE],
                     dict(paths), dict(witnesses), records)


@lru_cache(maxsize=1)
def _installed_release() -> Crosswalk:
    return load_crosswalk(ROOT)


def lookup_crosswalk(identifier: str, *, direction: str, offset: int = 0, limit: int = 10) -> dict[str, Any]:
    pattern = {"forward": FORWARD_ID_PATTERN, "reverse": REVERSE_ID_PATTERN}.get(direction)
    if (not pattern or not isinstance(identifier, str) or len(identifier) > 128
            or not re.fullmatch(pattern, identifier)):
        raise ValueError("Invalid crosswalk direction or identifier")
    if type(offset) is not int or not 0 <= offset <= 100000 or type(limit) is not int or not 1 <= limit <= 25:
        raise ValueError("Invalid crosswalk page bounds")
    response = {"schema": "appsec-review/control-crosswalk-page/1", "release": RELEASE,
                "authority": "reference_context_only", "direction": direction, "identifier": identifier}
    try:
        book = _installed_release()
    except CatalogUnavailable as exc:
        return {**response, "disposition": UNAVAILABLE, "catalog_gaps": [exc.source],
                "catalog_pins": {}, "records": {}, "results": [], "total_paths": None, "next_offset": None}
    paths = book.paths.get(identifier, [])
    page = paths[offset:offset + limit]
    if direction == "forward":
        status = book.dispositions.get(identifier, "unknown_requirement")
    else:
        status = "mapped" if paths else "no_published_path"
    ids = {node for path in page for node in path}
    if identifier in book.records:
        ids.add(identifier)
    if status in {NOT_REVIEWED, NO_MAPPING, UNAVAILABLE}:
        response["disposition_ref"] = f"release.dispositions.{status}[{identifier}]"
    return {**response, "disposition": status, "catalog_gaps": [book.missing[identifier]] if status == UNAVAILABLE else [],
            "catalog_pins": deepcopy(book.pins), "records": {k: book.records[k].copy() for k in sorted(ids)},
            "results": [book.result(path) for path in page], "total_paths": len(paths),
            "next_offset": offset + limit if offset + limit < len(paths) else None}
