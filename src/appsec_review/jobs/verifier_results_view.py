"""What the independent verifiers decided on the claims of a review, written once and read for the reports.

A review with one verifier has this document only when claims stay open because of what that verifier said or did not
read. Its reports say that one verifier checked the claims.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
import json
from pathlib import Path
from typing import Any

from appsec_review.jobs.bound_artifacts import read_bound_json
from appsec_review.review.models import IntegrityError
from appsec_review.review.verifier_facts import objection_of, unread_of
from appsec_review.review.verifier_models import DISAGREES, RESULT_WORDS, UNCHECKED, UNCHECKED_WORDS, UNREAD_WORDS, VerifierSlot
from appsec_review.review.verifier_pair import JOINT_OUTCOMES, PanelOutcome, panel_counts, panel_of
from appsec_review.runtime.artifacts import completed_instances

FILE_NAME = "verifier-results.json"
REVIEW_JOB = "job_inference_security_review"
SCHEMA = "appsec-review/verifier-results/1"
TITLE = "Not confirmed by all verifiers"
NOTE = ("Every claim is checked by all verifiers, and only a claim that all of them confirmed for the same fault is an "
        "issue. The claims here are neither confirmed nor refuted. A claim they all confirmed where no machine check "
        "could judge the missing bound is in the verification backlog.")
TITLE_ONE = "Not confirmed by the verifier"
NOTE_ONE = ("One verifier checked the claims. It rejects the claims here, or left code unread where their value comes "
            "in. They are neither confirmed nor refuted: nothing proves that the verifier is right.")
VERIFIER_DISAGREES = "verifier_disagrees"
CHECK_UNREAD = PanelOutcome.CHECK_UNREAD.value
OUTCOME_WORDS = {
    "confirmed": "confirmed by all verifiers", UNCHECKED: UNCHECKED_WORDS, "refuted": "rejected by all verifiers",
    "verifiers_disagree": "verifiers disagree", "verifiers_confirm_different_faults": "verifiers confirm different faults",
    "verifiers_undecided": "no verifier could decide", "verifier_missing": "not all verifiers answered",
    "no_verifier_answered": "no verifier answered",
    "verifiers_are_finders": "confirmed only by models that also found it",
    "confirmed_then_ruled_out": "confirmed by all verifiers, ruled out by the dependency's version",
    VERIFIER_DISAGREES: DISAGREES,
    CHECK_UNREAD: UNREAD_WORDS,
}
HEADINGS = ("Claim", "Result", "What each verifier said")


def _open_result(row: Mapping[str, Any]) -> dict[str, Any] | None:
    """Why a claim stays open, for a claim that its verifiers did not decide together; ``None`` when they did."""
    unread = list(unread_of(row))
    if (panel := panel_of(row)) is not None:
        found = None if panel["outcome"] in JOINT_OUTCOMES else {
            "outcome": panel["outcome"], "verifiers": [dict(item) for item in panel["verifiers"]]}
    elif (objection := objection_of(row)) is not None:
        who = {"provider": objection["provider"], "model": objection["model"]}
        found = {"outcome": VERIFIER_DISAGREES, "verifiers": [{
            "configured": who, "answered_by": who, "stand_in": False, "result": "reject", "reason": None,
            "rationale": objection["reason"], "supports": [],
            "contradicts": [{key: item[key] for key in ("relation_id", "predicate", "entity_id", "locator")}
                            for item in objection["cited"]]}]}
    else:
        found = {"outcome": CHECK_UNREAD, "verifiers": []} if unread else None
    return found if found is None or found["outcome"] != CHECK_UNREAD else {**found, "unread": unread}


def needed(slots: Sequence[VerifierSlot], *rows: Iterable[Mapping[str, Any]]) -> bool:
    """Whether a review writes the document: always with several verifiers, else when it has a claim to list."""
    return len(slots) > 1 or any(_open_result(row) is not None for part in rows for row in part)


def build(*, run_id: str, ledger_head_sha256: str, slots: Sequence[VerifierSlot],
          adjudications: Iterable[Mapping[str, Any]], titles: Mapping[str, str],
          club: Iterable[Mapping[str, Any]] = (), chains: Iterable[Mapping[str, Any]] = ()) -> dict[str, Any]:
    """The document of one review: the count of each joint result, and every claim without a joint one."""
    sources = {"review": [(row, titles.get(str(row["claim_id"]), "")) for row in adjudications],
               "independent_club": [(row, str(row.get("statement") or "")) for row in club]}
    rows = [{"source": source, "claim_id": row["claim_id"], "title": title, **found}
            for source, items in sources.items() for row, title in items if (found := _open_result(row)) is not None]
    counts = {source: panel_counts(row for row, _title in items) for source, items in sources.items()}
    if len(slots) < 2:
        counts = {source: dict(sorted(Counter(str(row["outcome"]) for row in rows if row["source"] == source).items()))
                  for source in sources}
    return {
        "schema": SCHEMA, "run_id": run_id, "ledger_head_sha256": ledger_head_sha256,
        "verifiers": [{"verifier": slot.name, "provider": slot.provider, "model": slot.model} for slot in slots],
        "counts": counts,
        "attack_chains": [{"chain_id": row["chain_id"], "limitations": list(row["limitations"])} for row in chains
                          if row["status"] == "insufficient_evidence"
                          and any("verifiers " in str(text) for text in row["limitations"])],
        "claims": sorted(rows, key=lambda row: (row["source"], row["claim_id"])),
    }


def published(run_root: Path) -> Mapping[str, Any] | None:
    """The document of the run's last completed review, for reports that need no certified input."""
    for _name, attempt, _status in reversed(completed_instances(run_root, REVIEW_JOB)):
        for path in sorted((attempt / "out").rglob(FILE_NAME)):
            try:
                document = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                return None
            if isinstance(document, Mapping) and (document.get("schema"), document.get("run_id")) == (SCHEMA, run_root.name):
                return document
    return None


def certified(run_root: Path, gate: Mapping[str, Any]) -> Mapping[str, Any] | None:
    """The document the publication gate certified; ``None`` for a review that has none."""
    for row in gate.get("bindings") or ():
        path = str(row.get("path")) if isinstance(row, Mapping) else ""
        if path.endswith(f"/{FILE_NAME}"):
            document = read_bound_json(Path(run_root), {"path": path, "sha256": str(row.get("sha256"))})
            if document.get("schema") != SCHEMA or document.get("run_id") != Path(run_root).name:
                raise IntegrityError("the certified verifier results belong to another run or format")
            return document
    return None


def _one(document: Mapping[str, Any]) -> bool:
    return len(document["verifiers"]) == 1


def title(document: Mapping[str, Any]) -> str:
    return TITLE_ONE if _one(document) else TITLE


def note(document: Mapping[str, Any]) -> str:
    return NOTE_ONE if _one(document) else NOTE


def summary_lines(document: Mapping[str, Any]) -> list[tuple[str, str]]:
    lines = [("Verifier" if _one(document) else "Verifiers", ", ".join(str(item["model"]) for item in document["verifiers"]))]
    always = {VERIFIER_DISAGREES if _one(document) else "verifiers_disagree"}
    if "counts" in document and not _one(document):
        counts = Counter[str]()
        for part in document["counts"].values():
            counts.update(part)
        lines.append(("Claims checked", str(sum(counts.values()))))
        always |= {"confirmed", "refuted"}
    else:       # one verifier, or a risk exception hides a claim: only the listed ones can be counted
        counts = Counter(str(row["outcome"]) for row in document["claims"])
    lines += [(words[0].upper() + words[1:], str(counts[name])) for name, words in OUTCOME_WORDS.items()
              if counts[name] or name in always]
    if document["attack_chains"]:
        lines.append(("Attack chains without a joint answer", str(len(document["attack_chains"]))))
    return lines


def _place(locator: str) -> str:
    return str(locator).partition("#")[0]


def verifier_words(item: Mapping[str, Any]) -> str:
    """One verifier's model, result, reason and the code it cited."""
    model = (item.get("answered_by") or item["configured"])["model"]
    text = f"{model}{' (stand-in)' if item['stand_in'] else ''}: {RESULT_WORDS[item['result']]}"
    reasons = [str(value) for value in (item.get("reason"), item.get("rationale")) if value]
    places = sorted({_place(row["locator"]) for row in (*item["supports"], *item["contradicts"])})
    return text + (f" - {'; '.join(reasons)}" if reasons else "") + (f" [{', '.join(places)}]" if places else "")


def table_rows(document: Mapping[str, Any]) -> list[tuple[str, str, str]]:
    """The claims without a joint result, those on which the verifiers disagree first."""
    order = list(OUTCOME_WORDS)
    rows = sorted(document["claims"], key=lambda row: (order.index(row["outcome"]), row["claim_id"]))
    return [(f"{row['claim_id']} {row['title']}".strip(), OUTCOME_WORDS[row["outcome"]],
             "; ".join([*(verifier_words(item) for item in row["verifiers"]),
                        *(f"not read: {place}" for place in row.get("unread") or ())])) for row in rows]


def chain_lines(document: Mapping[str, Any]) -> list[str]:
    return [f"attack chain {row['chain_id']}: {'; '.join(row['limitations'])}" for row in document["attack_chains"]]


__all__ = ["CHECK_UNREAD", "FILE_NAME", "HEADINGS", "NOTE", "SCHEMA", "TITLE", "VERIFIER_DISAGREES", "build", "certified",
           "chain_lines", "needed", "note", "published", "summary_lines", "table_rows", "title"]
