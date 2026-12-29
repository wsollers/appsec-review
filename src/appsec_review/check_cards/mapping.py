"""What existing questions already answer, and which OWASP controls no item asks about."""
from __future__ import annotations

import hashlib
import json
import tomllib
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from appsec_review.application_paths import application_root

from .answers import Answer, Citation
from .library import DIRECTORY, Library, require
from .selection import Selection

SCHEMA = "appsec-review/check-card-mapping/1"


@dataclass(frozen=True, slots=True)
class Procedure:
    satisfied: tuple[str, ...] = ()
    failed: tuple[str, ...] = ()
    part: tuple[str, ...] = ()
    none: str = ""


@dataclass(frozen=True, slots=True)
class Template:
    items: tuple[str, ...]
    rest: str = ""


@dataclass(frozen=True, slots=True)
class CardMapping:
    sha256: str
    procedures: Mapping[str, Procedure]  # "<control> <recognizer>"
    templates: Mapping[str, Template]


def load_mapping(library: Library, directory: Path | None = None) -> CardMapping:
    """The mapping. It must name every procedure and every threat template, and nothing else."""
    from appsec_review.owasp_workbench.obligations import PROCEDURES

    path = (directory or application_root(DIRECTORY / "mapping.toml") / DIRECTORY) / "mapping.toml"
    payload = path.read_bytes()
    data = tomllib.loads(payload.decode("utf-8"))
    require(set(data) == {"schema", "procedures", "templates"} and data["schema"] == SCHEMA, "mapping: wrong shape")
    known = {f"{rule.control} {rule.recognizer}" for rule in PROCEDURES}
    _same(set(data["procedures"]), known, "procedures")
    root = application_root(Path("data/reference/threat-model/threat-templates.json"))
    threats = json.loads((root / "data/reference/threat-model/threat-templates.json").read_text(encoding="utf-8"))
    _same(set(data["templates"]),
          {row["template_id"] for name in ("templates", "element_templates") for row in threats[name]}, "templates")
    procedures = {}
    for key, row in data["procedures"].items():
        require(set(row) == {"none"} or set(row) == {"satisfied", "failed", "part"}, f"mapping {key}: wrong fields")
        entry = Procedure(**{name: value if name == "none" else _items(library, key, value) for name, value in row.items()})
        control, recognizer = key.split(" ")
        require(entry.none or entry.satisfied or entry.failed or entry.part, f"mapping {key}: names no item")
        require(not set(entry.part) & {*entry.satisfied, *entry.failed}, f"mapping {key}: an item is both whole and part")
        for item in (*entry.satisfied, *entry.failed, *entry.part):
            require(f"recognizer:{recognizer}" in library.card(item.split(".")[0]).applies_to,
                    f"mapping {key}: the card of {item} does not apply where the procedure does")
        for item in (*entry.satisfied, *entry.failed):
            require(control in library.items[item].controls, f"mapping {key}: {item} does not ask about {control}")
        procedures[key] = entry
    templates = {}
    for key, row in data["templates"].items():
        require({"items"} <= set(row) <= {"items", "rest"}, f"mapping {key}: wrong fields")
        templates[key] = Template(_items(library, key, row["items"]), row.get("rest", ""))
        require(templates[key].items or templates[key].rest, f"mapping {key}: names no item and no reason")
    return CardMapping(hashlib.sha256(payload).hexdigest(), procedures, templates)


def _same(named: set[str], known: set[str], what: str) -> None:
    require(named == known, f"mapping {what}: missing {sorted(known - named)}, unknown {sorted(named - known)}")


def _items(library: Library, where: str, items: Sequence[str]) -> tuple[str, ...]:
    require(len(set(items)) == len(items), f"mapping {where}: an item is named twice")
    require(set(items) <= set(library.items), f"mapping {where}: unknown items {sorted(set(items) - set(library.items))}")
    return tuple(items)


def reuse(mapping: CardMapping, selection: Selection, location: str,
          results: Mapping[str, tuple[str, Sequence[Citation]]]) -> tuple[Answer, ...]:
    """Item answers that the accepted procedure results of this place already give.

    ``results`` maps a procedure to its outcome and citations. Only ``satisfied`` and ``not_satisfied`` with a
    citation settle an item; every other item is asked. A problem is never hidden by another procedure.
    """
    asked, found = selection.asked(location), {}
    for key in sorted(results):
        outcome, citations = results[key]
        entry = mapping.procedures[key]
        if not citations or outcome not in ("satisfied", "not_satisfied"):
            continue
        problem = outcome == "not_satisfied"
        for item in entry.failed if problem else entry.satisfied:
            if item in asked and (item not in found or problem):
                found[item] = Answer(selection.library_sha256, location, item,
                                     "problem_found" if problem else "no_problem_found", "reused",
                                     detail=f"answered by {key}", citations=tuple(citations))
    return tuple(found[item] for item in asked if item in found)


def control_report(library: Library) -> dict[str, Any]:
    """Every ASVS control: asked by an item, only linked to a card through a CWE, or without a card."""
    from appsec_review.owasp_workbench.crosswalk import DIRECTORY as CROSSWALK, load_mode_release

    release = load_mode_release(application_root(CROSSWALK / "release.toml"))
    root = application_root(Path("data/reference/owasp/catalogs/asvs-5.0.0.json"))
    catalog = json.loads((root / "data/reference/owasp/catalogs/asvs-5.0.0.json").read_text(encoding="utf-8"))
    homes, rows = library.homes, []
    for record in catalog["records"]:
        control = record["id"]
        weaknesses = sorted({mode.cwe for mode in release.modes.values() if control in mode.controls})
        items = [item.id for item in library.items.values() if control in item.controls]
        cards = sorted({homes[cwe] for cwe in weaknesses if cwe in homes})
        reasons = [f"{cwe}: {library.left_out[cwe]}" for cwe in weaknesses if cwe in library.left_out]
        rows.append({"control": control, "level": min(record["levels"]), "text": record["text"],
                     "state": "asked" if items else "linked" if cards else "no_card",
                     "items": items, "cards": cards,
                     "reason": "" if items or cards else " ".join(reasons) or "The crosswalk links no weakness to it."})
    states = ("asked", "linked", "no_card")
    return {"schema": "appsec-review/check-card-controls/1", "release": library.release_id,
            "library_sha256": library.sha256, "catalog": f"ASVS {catalog['version']}",
            "counts": {state: sum(row["state"] == state for row in rows) for state in states},
            "controls": rows}


def render_controls(report: Mapping[str, Any]) -> str:
    counts = report["counts"]
    lines = [f"# {report['catalog']} controls and check cards ({report['release']})", "",
             f"{counts['asked']} controls are asked about by an item, {counts['linked']} are only linked to a card "
             f"through a weakness, and {counts['no_card']} have no card.", ""]
    for state, title in (("no_card", "Without a card"), ("linked", "Linked, but no item asks about it")):
        lines += [f"## {title}", "", "| Control | Level | Requirement | " + ("Why |" if state == "no_card" else "Cards |"),
                  "| --- | --- | --- | --- |"]
        lines += [f"| {row['control']} | {row['level']} | {row['text'].replace('|', '/')} | "
                  f"{row['reason'] or ', '.join(row['cards'])} |" for row in report["controls"] if row["state"] == state]
        lines.append("")
    return "\n".join(lines)
