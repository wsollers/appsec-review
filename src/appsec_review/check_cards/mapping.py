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

from .answers import Answer, Citation, Shown, resolves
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
class ProcedureResult:
    """What an existing procedure concluded at a place.

    ``citations`` are those its own resolver accepted for this place; one in a caller or callee names the function.
    ``shown`` is the source it was given there, from its sealed receipt.
    """
    outcome: str
    citations: tuple[Citation, ...]
    source_sha256: str
    shown: tuple[Shown, ...]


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
            require(control in library.items[item].controls or control in library.items[item].partial,
                    f"mapping {key}: {item} does not ask about {control}")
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


def reuse(library: Library, mapping: CardMapping, selection: Selection, location: str,
          results: Mapping[str, ProcedureResult]) -> tuple[Answer, ...]:
    """Item answers that the accepted procedure results of this place already give.

    A result counts only where its recogniser found the place, for the same source, and when every citation resolves
    in the source it was shown. It judged one control, so an item that settles another control here is asked.
    Every other item is asked too. A problem is never hidden by another procedure.
    """
    require(library.sha256 == selection.library_sha256, "the selection was made with another card release")
    place = next((entry for entry in selection.locations if entry.id == location), None)
    require(place is not None, f"unknown place {location!r}")
    asked, found = selection.asked(location), {}
    for key in sorted(results):
        result, entry, (control, recognizer) = results[key], mapping.procedures[key], key.split(" ")
        if (result.outcome not in ("satisfied", "not_satisfied") or f"recognizer:{recognizer}" not in place.facts
                or result.source_sha256 != place.source_sha256 or not result.citations
                or not all(resolves(citation, place, result.shown) for citation in result.citations)):
            continue
        problem = result.outcome == "not_satisfied"
        for item in entry.failed if problem else entry.satisfied:
            others = {name for name in library.items[item].controls if name != control
                      and library.control_applies(name, place.facts, place.language)}
            if item in asked and not others and (item not in found or problem):
                found[item] = Answer(selection.library_sha256, location, item,
                                     "problem_found" if problem else "no_problem_found", "reused",
                                     detail=f"answered by {key}", citations=result.citations,
                                     source_sha256=place.source_sha256, control=control)
    return tuple(found[item] for item in asked if item in found)


def control_report(library: Library, level: int = 2) -> dict[str, Any]:
    """Every ASVS control in a review of this level: asked by items, partly asked, only linked to a card through a
    CWE, or without a card."""
    from appsec_review.owasp_workbench.crosswalk import DIRECTORY as CROSSWALK, load_mode_release

    release = load_mode_release(application_root(CROSSWALK / "release.toml"))
    root = application_root(Path("data/reference/owasp/catalogs/asvs-5.0.0.json"))
    catalog = json.loads((root / "data/reference/owasp/catalogs/asvs-5.0.0.json").read_text(encoding="utf-8"))
    homes, partly, beyond, rows = library.homes, library.partial(level), library.level3, []
    for record in catalog["records"]:
        control = record["id"]
        weaknesses = sorted({mode.cwe for mode in release.modes.values() if control in mode.controls})
        items = [item.id for item in library.items.values() if control in item.controls and control not in partly]
        cards = sorted({homes[cwe] for cwe in weaknesses if cwe in homes})
        reasons = [f"{cwe}: {library.left_out[cwe]}" for cwe in weaknesses if cwe in library.left_out]
        rows.append({"control": control, "level": min(record["levels"]), "text": record["text"],
                     "state": "asked" if items else "partial" if control in partly else "linked" if cards else "no_card",
                     "items": items or sorted(partly.get(control, ())), "cards": cards,
                     "not_asked": partly.get(control, {}),
                     "not_asked_at_level_3": beyond.get(control, ""),
                     "reason": "" if items or cards or control in partly else " ".join(reasons) or "The crosswalk links no weakness to it."})
    states = ("asked", "partial", "linked", "no_card")
    return {"schema": "appsec-review/check-card-controls/3", "release": library.release_id, "review_level": level,
            "library_sha256": library.sha256, "catalog": f"ASVS {catalog['version']}",
            "counts": {state: sum(row["state"] == state for row in rows) for state in states},
            "controls": rows}


def render_controls(report: Mapping[str, Any]) -> str:
    counts = report["counts"]
    more = [f"{row['control']}: {row['not_asked_at_level_3']}" for row in report["controls"] if row["not_asked_at_level_3"]]
    lines = [f"# {report['catalog']} controls and check cards ({report['release']})", "",
             f"In a review of level {report['review_level']} the items ask the core of {counts['asked']} controls and a part of {counts['partial']}. "
             f"{counts['linked']} are only linked to a card through a weakness, and {counts['no_card']} have no card.", ""]
    if report["review_level"] < 3 and more:
        lines += ["## Asked, but level 3 requires more", "", *(f"- {row}" for row in more), ""]
    for state, title, last in (("no_card", "Without a card", "Why"),
                               ("linked", "Linked, but no item asks about it", "Cards"),
                               ("partial", "Partly asked", "Not asked")):
        lines += [f"## {title}", "", f"| Control | Level | Requirement | {last} |", "| --- | --- | --- | --- |"]
        lines += [f"| {row['control']} | {row['level']} | {row['text'].replace('|', '/')} | "
                  + (row["reason"] or "; ".join(dict.fromkeys(row["not_asked"].values()))
                     or ", ".join(row["cards"])).replace("|", "/") + " |"
                  for row in report["controls"] if row["state"] == state]
        lines.append("")
    return "\n".join(lines)
