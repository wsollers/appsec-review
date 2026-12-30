"""A failure that both models agreed on in an earlier attempt of the same run never disappears without a word.

Asking again can end differently: the models see other source, or do not reach a verdict. The new answer stands as it
is, and what an earlier completed attempt found about the same unchanged code is named next to it. It is never taken
over as a verdict.
"""
from __future__ import annotations

from collections.abc import Iterable, Iterator, Mapping, Sequence
from contextlib import closing
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import sqlite3
from typing import Any

from appsec_review.runtime.artifacts import ATTEMPT_DIR_RE, COMPLETED_TERMINAL_STATUSES
from appsec_review.storage import canonical_json

from .failures import Failed, place_of
from .observations import NO_FAILURE_FOUND

INDEX, FAMILY = "owasp_workbench", "control-result"
AGREED = "independently_assessed"
NOT_READ = "its answers cannot be read, so a failure that it found may not be named here"


@dataclass(frozen=True)
class Earlier:
    """One agreed failure of an earlier attempt, and the components whose rows had it."""

    attempt: str
    key: str
    control: str
    components: tuple[str, ...]
    snapshot: str
    text: str


def _key(record: Mapping[str, Any], answer: Mapping[str, Any]) -> str:
    """The same control, question, function and bytes, in every attempt and under every component."""
    failed = Failed(record, (answer,), place_of(answer))
    subject = answer["obligation"].get("subject") or {}
    return canonical_json({**failed.key, "content": subject.get("content_sha256")}).decode()


def _agreed(record: Mapping[str, Any]) -> Iterator[tuple[str, str, Mapping[str, Any]]]:
    """What both models decided alike: the key and the outcome of each such answer."""
    for answer in record.get("obligations") or ():
        outcome = str(answer.get("final_outcome") or "")
        if outcome == NO_FAILURE_FOUND or answer.get("disposition") == AGREED:
            yield _key(record, answer), outcome, answer


def _completed(instance: Path, attempt_id: str) -> list[Path]:
    """The attempts before this one that ended cleanly, so that their output is sealed; the newest first."""
    current = ATTEMPT_DIR_RE.fullmatch(attempt_id)
    if current is None or not instance.is_dir():
        return []
    found = []
    for folder in instance.iterdir():
        match = ATTEMPT_DIR_RE.fullmatch(folder.name)
        if match is None or folder.is_symlink() or int(match[1]) >= int(current[1]):
            continue
        try:
            status = json.loads((folder / "status.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if isinstance(status, Mapping) and status.get("terminal_status") in COMPLETED_TERMINAL_STATUSES:
            found.append((int(match[1]), folder))
    return [folder for _, folder in sorted(found, reverse=True)]


def _records(attempt: Path) -> Iterator[Mapping[str, Any]]:
    """The published rows with an agreed answer, one component in memory at a time."""
    root = attempt / "out" / INDEX
    with closing(sqlite3.connect(f"{(root / 'owasp_workbench.sqlite').as_uri()}?mode=ro", uri=True)) as index:
        wanted = dict(index.execute(
            "SELECT fingerprint, sha256 FROM owasp_shards WHERE family = ? ORDER BY fingerprint", (FAMILY,)))
    files = {path.stem: path for path in (root / FAMILY).glob("*/*.json")}
    for fingerprint, sha256 in wanted.items():
        content = files[fingerprint].read_bytes()
        if hashlib.sha256(content).hexdigest() != sha256:
            raise ValueError(f"{files[fingerprint].name} is not what the attempt published")
        if AGREED.encode() in content or NO_FAILURE_FOUND.encode() in content:
            yield from json.loads(content)["records"]


def read_earlier(instance: Path, attempt_id: str) -> tuple[list[Earlier], list[str]]:
    """The newest agreed answer of the earlier attempts to each question, where it was a failure; and what is missing.

    A failure that a later attempt already decided otherwise was named there.
    """
    newest: dict[str, tuple[str, str, Mapping[str, Any], Mapping[str, Any], set[str]]] = {}
    unread = []
    for attempt in _completed(instance, attempt_id):
        found: dict[str, tuple[str, str, Mapping[str, Any], Mapping[str, Any], set[str]]] = {}
        try:
            for record in _records(attempt):
                for key, outcome, answer in _agreed(record):
                    if key in newest:
                        continue
                    known = found.get(key)
                    if known is None or (outcome == "not_satisfied") > (known[1] == "not_satisfied"):
                        row = {name: record.get(name) for name in ("control_identity", "target_snapshot")}
                        found[key] = (attempt.name, outcome, row, answer, set())
                    if outcome == found[key][1]:
                        found[key][4].add(str(record.get("component_id")))
        except (OSError, ValueError, KeyError, TypeError, sqlite3.Error) as error:
            unread.append(f"earlier attempt {attempt.name}: {NOT_READ} ({type(error).__name__})")
        newest.update(found)
    return [Earlier(attempt, key, str(row["control_identity"]), tuple(sorted(components)),
                    str(row["target_snapshot"]), _named(row, answer, attempt))
            for key, (attempt, outcome, row, answer, components) in sorted(newest.items())
            if outcome == "not_satisfied"], unread


def _named(record: Mapping[str, Any], answer: Mapping[str, Any], attempt: str) -> str:
    control = str(record["control_identity"]).rsplit(":", 1)[-1]
    place = place_of(answer)
    where = (f"{place['function'] or 'code'} ({place['path']}, lines {place['start_line']}-{place['end_line']})"
             if place else "a question that names no function")
    return f"{control}, {where}: earlier attempt failed, both models agreed ({attempt})"


def note_earlier(rows: Iterable[Mapping[str, Any]], results: Iterable[Mapping[str, Any]], earlier: Sequence[Earlier],
                 ) -> tuple[dict[str, dict[str, list[str]]], list[str]]:
    """The gaps and limitations to add by row, and the gaps for which this attempt has no row.

    No note where both models agree on the failure again. Where they agree on another answer it is a limitation of that
    row; without an agreed answer, or without the question, it is a gap.
    """
    notes: dict[str, dict[str, list[str]]] = {}
    if not earlier:
        return notes, []
    by_id = {str(row["row_id"]): row for row in rows}
    of_component = {(str(row["control_identity"]), str(row["component_id"])): name for name, row in by_id.items()}
    wanted = {item.key for item in earlier}
    asked: dict[str, dict[str, str]] = {}
    decided: dict[str, set[str]] = {}
    for result in results:
        name = str(result["row_id"])
        record = {"control_identity": by_id[name]["control_identity"], "component_id": by_id[name]["component_id"],
                  "obligations": result.get("obligations") or ()}
        agreed = {id(answer): outcome for _, outcome, answer in _agreed(record)}
        for answer in record["obligations"]:
            if (key := _key(record, answer)) in wanted:
                outcome = agreed.get(id(answer), "")
                asked.setdefault(key, {})[name] = outcome
                decided.setdefault(key, set()).add(outcome)
    snapshots = {str(row["target_id"]) for row in by_id.values()}
    without_row = []
    for item in earlier:
        outcomes = decided.get(item.key, set())
        if "not_satisfied" in outcomes or item.snapshot not in snapshots:
            continue
        places = asked.get(item.key) or {
            of_component[item.control, component]: "" for component in item.components
            if (item.control, component) in of_component}
        agreed_now = sorted(outcomes - {""})
        if agreed_now:
            kind, text = "limitations", f"{item.text}; now they agree on {' and '.join(agreed_now)}"
        else:
            kind, text = "gaps", (f"{item.text}; this attempt has no agreed answer" if outcomes
                                  else f"{item.text}; this attempt did not ask it")
        for name in places:
            notes.setdefault(name, {"gaps": [], "limitations": []})[kind].append(text)
        if not places:
            without_row.append(text)
    return notes, without_row
