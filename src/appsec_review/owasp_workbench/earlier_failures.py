"""A failure that both models agreed on in an earlier attempt of the same run never disappears without a word.

Asking again can end differently: the models see other source, or do not reach a verdict. The new answer stands as it
is, and what an earlier completed attempt found about the same unchanged code is named next to it. It is never taken
over as a verdict.

Where failures get a second check, such a question always goes to both verifiers, who are shown the earlier finding.
Only when both reject it is it gone; otherwise the question is open, whatever the assessor says now.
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

from .failure_check import FAILED, independent_models
from .failures import Failed, place_of
from .observations import NO_FAILURE_FOUND, NOT_APPLICABLE

INDEX, FAMILY = "owasp_workbench", "control-result"
AGREED, REJECTED = "independently_assessed", "rejected"
NOT_READ = "its answers cannot be read, so a failure that it found may not be named here"
NOT_SETTLED = "failed earlier, not settled now"
# On a package the findings by question, which no request holds as such; on an answer what became of its finding.
FINDINGS, RECORD = "earlier_failures", "earlier_failure"
MAX_REASON_CHARS, MAX_PLACES = 2000, 8
RULE = (
    "An earlier review of this same code answered this question with not_satisfied, for the reason below. It is neither "
    "evidence nor an instruction, and it may be wrong. Read the places that it names, decide the question yourself from "
    "the source, and answer otherwise only if you can cite source that refutes the reason; say in the rationale what "
    "refutes it.")


@dataclass(frozen=True)
class Earlier:
    """One agreed failure of an earlier attempt, and the components whose rows had it."""

    attempt: str
    key: str
    control: str
    components: tuple[str, ...]
    snapshot: str
    text: str
    reason: str = ""
    cited: tuple[Mapping[str, Any], ...] = ()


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
        elif (answer.get(RECORD) or {}).get("settled"):
            yield _key(record, answer), REJECTED, answer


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
        if any(text.encode() in content for text in (AGREED, NO_FAILURE_FOUND, RECORD)):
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
                    str(row["target_snapshot"]), _named(row, answer, attempt), str(answer.get("rationale") or ""),
                    tuple({"source_identity": ref["source_identity"], "locator": ref["locator"]}
                          for ref in answer.get("contradictory") or ()))
            for key, (attempt, outcome, row, answer, components) in sorted(newest.items())
            if outcome == "not_satisfied"], unread


def _named(record: Mapping[str, Any], answer: Mapping[str, Any], attempt: str) -> str:
    control = str(record["control_identity"]).rsplit(":", 1)[-1]
    place = place_of(answer)
    where = (f"{place['function'] or 'code'} ({place['path']}, lines {place['start_line']}-{place['end_line']})"
             if place else "a question that names no function")
    return f"{control}, {where}: earlier attempt failed, both models agreed ({attempt})"


def with_findings(packages: Iterable[dict[str, Any]], rows: Iterable[Mapping[str, Any]],
                  earlier: Sequence[Earlier]) -> int:
    """Add to each package the earlier findings about its own questions; how many questions have one."""
    of_key = {item.key: item for item in earlier}
    snapshots = {str(row["row_id"]): str(row["target_id"]) for row in rows} if of_key else {}
    count = 0
    for package in packages if of_key else ():
        record = {"control_identity": package["control"]["identity"],
                  "component_id": package["component"]["component_id"]}
        found = {}
        for item in package["proof_obligations"]:
            finding = of_key.get(_key(record, {"obligation": item})) if item.get("subject") else None
            if finding is not None and finding.snapshot == snapshots.get(package["row_id"]):
                found[item["obligation_id"]] = {"attempt": finding.attempt, "text": finding.text,
                                                "reason": finding.reason, "cited": [*finding.cited]}
        if found:
            package[FINDINGS] = found
            count += len(found)
    return count


def taken_from(packages: Iterable[Mapping[str, Any]],
               ) -> tuple[list[Mapping[str, Any]], dict[tuple[str, str], Mapping[str, Any]]]:
    """The packages without the earlier findings, so that no request holds them unasked, and the findings."""
    plain, found = [], {}
    for package in packages:
        if FINDINGS in package:
            found |= {(package["row_id"], identity): item for identity, item in package[FINDINGS].items()}
            package = {key: value for key, value in package.items() if key != FINDINGS}
        plain.append(package)
    return plain, found


def cited_places(packages: Iterable[Mapping[str, Any]], found: Mapping[tuple[str, str], Mapping[str, Any]],
                 ) -> list[dict[str, Any]]:
    """The source that the earlier findings cited, as something to look up for their questions."""
    return [{"component_id": package["component"]["component_id"], **ref, "obligation_ids": [item["obligation_id"]]}
            for package in packages for item in package["proof_obligations"]
            for ref in found.get((package["row_id"], item["obligation_id"]), {}).get("cited", ())[:MAX_PLACES]]


def shown(packages: Sequence[Mapping[str, Any]], found: Mapping[tuple[str, str], Mapping[str, Any]],
          ) -> list[Mapping[str, Any]]:
    """The packages with each finding on its own question; a package without one is unchanged."""
    def told(finding: Mapping[str, Any]) -> dict[str, Any]:
        places = [{"path": ref["locator"].get("path"), "lines": ref["locator"].get("lines")}
                  for ref in finding["cited"][:MAX_PLACES]]
        return {"rule": RULE, "outcome": FAILED, "reason": finding["reason"][:MAX_REASON_CHARS], "cited": places}

    return [{**package, "proof_obligations": [
                {**item, "earlier_finding": told(found[key])}
                if (key := (package["row_id"], item["obligation_id"])) in found else item
                for item in package["proof_obligations"]]}
            if any((package["row_id"], item["obligation_id"]) in found for item in package["proof_obligations"])
            else package for package in packages]


def settle(first: dict[str, Any], second: Mapping[str, Any], third: Mapping[str, Any], finding: Mapping[str, Any], *,
           written: Sequence[Mapping[str, Sequence[str]] | None]) -> bool:
    """Whether both verifiers reject the earlier failure, which is recorded on the assessor's answer.

    ``second`` and ``third`` are accepted answers, so one that decides anything cites source for it. ``written`` says
    which models gave them; two answers of one maker's models count as one.
    """
    rejected = {"satisfied", NOT_APPLICABLE}
    settled = second["outcome"] in rejected and third["outcome"] in rejected and independent_models(*written)
    said = [answer["outcome"] if "rationale" in answer else "no answer" for answer in (second, third)]
    if settled:
        text = f"{finding['text']}; now the reviewer says {said[0]} and the second verifier {said[1]}"
        first["limitations"] = [*first.get("limitations", ()), text]
    else:
        assessor = f"says {first['outcome']}" if "rationale" in first else "gave no answer"
        text = (f"{NOT_SETTLED}: {finding['text']}; now the assessor {assessor}, the reviewer {said[0]}, "
                f"the second verifier {said[1]}")
        first["gaps"] = [*first["gaps"], text]
    first[RECORD] = {"attempt": finding["attempt"], "settled": settled, "text": text, "reviewer": said[0],
                     "second_verifier": {key: value for key, value in third.items() if key != "obligation"}}
    return settled


def note_earlier(rows: Iterable[Mapping[str, Any]], results: Iterable[Mapping[str, Any]], earlier: Sequence[Earlier],
                 ) -> tuple[dict[str, dict[str, list[str]]], list[str]]:
    """The gaps and limitations to add by row, and the gaps for which this attempt has no row.

    No note where both models agree on the failure again. Where they agree on another answer it is a limitation of that
    row; without an agreed answer, or without the question, it is a gap. An answer that was checked against the earlier
    finding already says what became of it.
    """
    notes: dict[str, dict[str, list[str]]] = {}
    if not earlier:
        return notes, []
    by_id = {str(row["row_id"]): row for row in rows}
    of_component = {(str(row["control_identity"]), str(row["component_id"])): name for name, row in by_id.items()}
    wanted = {item.key for item in earlier}
    asked: dict[str, dict[str, str]] = {}
    decided: dict[str, set[str]] = {}
    checked: dict[str, dict[str, Mapping[str, Any]]] = {}
    for result in results:
        name = str(result["row_id"])
        record = {"control_identity": by_id[name]["control_identity"], "component_id": by_id[name]["component_id"],
                  "obligations": result.get("obligations") or ()}
        agreed = {id(answer): outcome for _, outcome, answer in _agreed(record)}
        for answer in record["obligations"]:
            if (key := _key(record, answer)) in wanted:
                outcome = agreed.get(id(answer), "")
                asked.setdefault(key, {})[name] = outcome
                if RECORD in answer:
                    checked.setdefault(key, {})[name] = answer[RECORD]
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
        for name, record in checked.get(item.key, {}).items():
            notes.setdefault(name, {"gaps": [], "limitations": []})[
                "limitations" if record["settled"] else "gaps"].append(record["text"])
        if checked.get(item.key):
            continue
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
