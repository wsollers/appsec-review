"""A small made-up release for the check-card tests."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

from appsec_review.check_cards.library import Library, load_library, reference
from appsec_review.check_cards.selection import Location

COPY = "recognizer:c_copy_sink/1"
LOG = "recognizer:c_log_sink/1"


def item(name: str = "size", **changes) -> dict:
    row = {"id": name, "owner": "inference", "question": f"Is {name} right?", "facts": ["callers"],
           "problem": f"{name} is wrong", "ruled_out": f"{name} is bounded", "controls": ["V1.4.1"]}
    return {key: value for key, value in {**row, **changes}.items() if value is not None}


def tool(name: str = "protections", checks=("pe.nx_compat", "elf.nx_stack")) -> dict:
    return item(name, owner="tool", facts=None, controls=None, tool_checks=list(checks))


def card(name: str = "copy", **changes) -> dict:
    row = {"schema": "appsec-review/check-card/1", "id": name, "version": 1, "title": name.title(),
           "intent": f"About {name}.", "cwes": ["CWE-787"], "languages": ["c", "cpp"], "applies_to": [COPY],
           "items": [item(), item("lifetime", controls=["V1.4.3"])]}
    return {key: value for key, value in {**row, **changes}.items() if value is not None}


LOG_CARD = card("log", cwes=["CWE-532"], languages=["any"], applies_to=[LOG],
                items=[item("personal-data", controls=["V16.2.5"])])


def toml(value) -> str:
    if isinstance(value, dict):
        return "{" + ", ".join(f"{json.dumps(key) if '.' in key else key} = {toml(entry)}" for key, entry in value.items()) + "}"
    if isinstance(value, list):
        return "[" + ", ".join(map(toml, value)) + "]"
    return json.dumps(value)


def write(directory: Path, *cards: dict, left_out: dict | None = None, extra: dict | None = None,
          control_facts: dict | None = None, priority: list | None = None) -> Path:
    """A release of ``cards`` in which every other CWE is left out, unless told otherwise."""
    (directory / "cards").mkdir(parents=True, exist_ok=True)
    rows = []
    for row in cards:
        data = "".join(f"{key} = {toml(value)}\n" for key, value in row.items()).encode()
        (directory / "cards" / f"{row['id']}.toml").write_bytes(data)
        rows.append({"id": row["id"], "sha256": hashlib.sha256(data).hexdigest()})
    homes = {cwe for row in cards for cwe in row["cwes"]}
    others = {cwe: "not part of this test" for cwe in sorted(reference().cwes - homes)}
    release = {"schema": "appsec-review/check-card-release/1", "release_id": "test", "cards": rows,
               **({"priority": priority} if priority else {}),
               "extra_cwes": extra if extra is not None else {"CWE-121": "Stack-based Buffer Overflow"},
               "left_out": others if left_out is None else left_out}
    if control_facts:
        release["control_facts"] = control_facts
    (directory / "release.toml").write_text(
        "".join(f"{key} = {toml(value)}\n" for key, value in release.items()), encoding="utf-8")
    return directory


def library(directory: Path, *cards: dict, **rest) -> Library:
    return load_library(write(directory, *(cards or (card(), LOG_CARD)), **rest))


def place(name: str, fact: str = COPY, *, component: str = "server", line: int = 10, language: str = "cpp",
          reach: str = "not_reachable", rank: int = 0, facts=()) -> Location:
    return Location(name, component, f"src/{name}.cpp", (line, line + 9), frozenset({fact, *facts}), language, reach, rank,
                    source_sha256=f"hash of {name}")
