"""What the independent verifiers decided on the claims of a review, written once and read for the reports.

A review with one verifier has this document only when claims stay open because of what that verifier said or did not
read. Its reports say that one verifier checked the claims.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Callable, Collection, Iterable, Mapping, Sequence
import json
from pathlib import Path
from typing import Any

from appsec_review.config.vetting import SEVERITY_LEVELS
from appsec_review.jobs.bound_artifacts import read_bound_json
from appsec_review.review.models import ClaimState, IntegrityError, Predicate
from appsec_review.review.secret_redaction import redact_prose_for_people
from appsec_review.review.verifier_facts import objection_of, unread_of
from appsec_review.review.verifier_models import (
    DISAGREES,
    RESULT_WORDS,
    UNCHECKED,
    UNCHECKED_WORDS,
    UNREAD_WORDS,
    VerifierSlot,
    finding_words,
    machine_check_missing,
)
from appsec_review.review.verifier_pair import JOINT_OUTCOMES, PanelOutcome, machine_check_words, panel_counts, panel_of
from appsec_review.runtime.artifacts import completed_instances

FILE_NAME = "verifier-results.json"
REVIEW_JOB = "job_inference_security_review"
SCHEMA = "appsec-review/verifier-results/1"
TITLE = "Not confirmed by all verifiers"
NOTE = ("Every claim is checked by all verifiers, and only a claim that all of them confirmed for the same fault is an "
        "issue. The claims here are neither confirmed nor refuted. A claim they all confirmed where no machine check "
        "could judge the missing bound is not here: it has a list of its own.")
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
UNCHECKED_LIST = "confirmed_unchecked"
UNCHECKED_TITLE = "Confirmed by all verifiers, automatic check incomplete"
UNCHECKED_NOTE = ("Every verifier confirmed each of these claims, and for the same fault. The automatic check could not tell "
                  "whether the bound is really missing. The claims are likely real, but they are not counted as "
                  "confirmed issues. A person should look at them first.")
NOT_RECORDED = "not recorded in this run"
_PLACES_SHOWN = 6
_OPEN_STATES = frozenset({ClaimState.PROPOSED, ClaimState.SUPPORTED, ClaimState.INSUFFICIENT_EVIDENCE, ClaimState.COVERAGE_GAP})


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


def _says_something(row: Mapping[str, Any]) -> bool:
    """Whether a claim was decided or at least one verifier answered."""
    if row.get("state") not in _OPEN_STATES:
        return True
    if (panel := panel_of(row)) is not None:
        return panel["outcome"] != PanelOutcome.NONE_ANSWERED
    return row["state"] == ClaimState.SUPPORTED or _open_result(row) is not None


def _each_once(adjudications: Iterable[Mapping[str, Any]], club: Iterable[Mapping[str, Any]],
               ) -> tuple[list[Mapping[str, Any]], list[Mapping[str, Any]]]:
    """The review's and the club's claims without the copy that doesn't count when both have the claim.

    The club gives such a claim no finding of its own, so the review's copy counts, whatever it says. The club's copy
    counts only when the review neither decided the claim nor got an answer from a verifier.
    """
    review, club = list(adjudications), list(club)
    club_says = {row["claim_id"] for row in club if _says_something(row)}
    left_to_club = {row["claim_id"] for row in review if row["claim_id"] in club_says and not _says_something(row)}
    from_review = {row["claim_id"] for row in review} - left_to_club
    return ([row for row in review if row["claim_id"] not in left_to_club],
            [row for row in club if row["claim_id"] not in from_review])


def _places(verifiers: Iterable[Mapping[str, Any]]) -> list[str]:
    """Where the verifiers see the fault: first what most of them cite, and a line before a whole function."""
    cited = [{(_place(item["locator"]), item["predicate"] == Predicate.AFFECTED_CONSTRUCT.value)
              for item in verifier["supports"]} for verifier in verifiers]
    at_fault = any(fault for places in cited for _place_text, fault in places)
    votes = Counter(place for places in cited for place in {text for text, fault in places if fault or not at_fault})

    def order(place: str) -> tuple[int, int, str]:
        start, _, end = place.rpartition(":")[2].partition("-")
        return -votes[place], int(end) - int(start) if start.isdigit() and end.isdigit() else 0, place

    return sorted(votes, key=order)


def _unchecked(row: Mapping[str, Any], ship_block: Mapping[str, Any] | None,
               before: Mapping[str, str] | None) -> dict[str, Any] | None:
    """What a person needs to judge a claim that every verifier confirmed and no machine check could judge.

    ``None`` for every other claim. A duplicate or a claim out of scope keeps the verifiers' joint result, but its own
    state says that it is no separate problem.
    """
    panel = panel_of(row)
    if (panel is None or panel["outcome"] != UNCHECKED or row.get("state") != "supported"
            or any(item["result"] != "confirm" for item in panel["verifiers"])):
        return None
    rated = {} if ship_block is None else ship_block["inputs"]["technical_severity"]
    return {
        "severity": {"rating": rated.get("rating"), "floor": rated.get("severity_floor"),
                     "ceiling": rated.get("severity_ceiling"), "before_vetting": None if before is None else dict(before)},
        "places": _places(panel["verifiers"]),
        "verifiers": [dict(item) for item in panel["verifiers"]],
        "reason": machine_check_words([item.get("machine_check") for item in panel["verifiers"]]),
    }


def needed(slots: Sequence[VerifierSlot], adjudications: Iterable[Mapping[str, Any]],
           club: Iterable[Mapping[str, Any]] = ()) -> bool:
    """Whether a review writes the document: always with several verifiers, else when it has a claim to list."""
    return len(slots) > 1 or any(
        _open_result(row) is not None for part in _each_once(adjudications, club) for row in part)


def build(*, run_id: str, ledger_head_sha256: str, slots: Sequence[VerifierSlot],
          adjudications: Iterable[Mapping[str, Any]], titles: Mapping[str, str],
          club: Iterable[Mapping[str, Any]] = (), chains: Iterable[Mapping[str, Any]] = (),
          ship_block_of: Callable[[str], Mapping[str, Any] | None] = lambda _claim_id: None,
          rating_before_of: Callable[[str], Mapping[str, str] | None] = lambda _claim_id: None) -> dict[str, Any]:
    """The document of one review: the count of each joint result, every claim without a joint one, and every claim
    that all verifiers confirmed without a machine check. ``ship_block_of`` gives the ship decision of a claim's finding,
    with its severity, and ``rating_before_of`` the ``range`` and ``basis`` of its rating before vetting. A claim that the
    review and the club both have is here once."""
    adjudications, club = _each_once(adjudications, club)
    sources = {"review": [(row, titles.get(str(row["claim_id"]), "")) for row in adjudications],
               "independent_club": [(row, str(row.get("statement") or "")) for row in club]}
    rows = [{"source": source, "claim_id": row["claim_id"], "title": title, **found}
            for source, items in sources.items() for row, title in items if (found := _open_result(row)) is not None]
    unchecked = [{"source": source, "claim_id": row["claim_id"], "title": title, **found}
                 for source, items in sources.items() for row, title in items
                 if machine_check_missing(panel_of(row))
                 and (found := _unchecked(row, ship_block_of(row["claim_id"]),
                                          rating_before_of(row["claim_id"]))) is not None]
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
        UNCHECKED_LIST: sorted(unchecked, key=lambda row: (row["source"], row["claim_id"])),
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
        counts[UNCHECKED] = len(document.get(UNCHECKED_LIST) or ())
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


def _for_people(row: Mapping[str, Any]) -> dict[str, Any]:
    """A listed claim for a report: no secret in its title or in what a verifier wrote."""
    def shown(text: Any) -> str | None:
        return None if text is None else redact_prose_for_people(str(text))

    verifiers = row["verifiers"]
    return {**row, "title": shown(row["title"]), "verifiers": None if verifiers is None else [
        {**item, "reason": shown(item.get("reason")), "rationale": shown(item.get("rationale"))} for item in verifiers]}


def table_rows(document: Mapping[str, Any]) -> list[tuple[str, str, str]]:
    """The claims without a joint result, those on which the verifiers disagree first."""
    order = list(OUTCOME_WORDS)
    rows = sorted(map(_for_people, document["claims"]), key=lambda row: (order.index(row["outcome"]), row["claim_id"]))
    return [(f"{row['claim_id']} {row['title']}".strip(), OUTCOME_WORDS[row["outcome"]],
             "; ".join([*(verifier_words(item) for item in row["verifiers"]),
                        *(f"not read: {place}" for place in row.get("unread") or ())])) for row in rows]


def _severity_order(row: Mapping[str, Any]) -> tuple[int, str]:
    rated = row["severity"]
    value = rated["rating"] or rated["ceiling"]
    return (SEVERITY_LEVELS.index(value) if value in SEVERITY_LEVELS else len(SEVERITY_LEVELS)), str(row["claim_id"])


def unchecked_rows(document: Mapping[str, Any] | None, packages: Iterable[Mapping[str, Any]] = (),
                   left_out: Collection[str] = ()) -> list[dict[str, Any]]:
    """The claims for the list ``UNCHECKED_TITLE``, the most severe first.

    ``packages`` are the report's own rows of unconfirmed findings. A run from before the list existed has only those.
    ``left_out`` are claims that the report shows elsewhere for a reason of their own.
    """
    listed = None if document is None else document.get(UNCHECKED_LIST)
    if listed is None:
        listed = [{"source": None, "claim_id": item["claim_id"], "title": item.get("title") or "",
                   "severity": {"rating": block.get("technical_severity"), "floor": block.get("technical_severity_floor"),
                                "ceiling": block.get("technical_severity_ceiling")},
                   "places": [], "verifiers": None, "said": finding_words(item.get("independence") or {}), "reason": None}
                  for item in packages if item.get("label") == UNCHECKED for block in (item.get("ship_block") or {},)]
    return sorted((_for_people(row) for row in listed if row["claim_id"] not in left_out), key=_severity_order)


def _severity_words(rated: Mapping[str, Any]) -> str:
    if rated["rating"]:
        return str(rated["rating"])
    if rated["floor"] and rated["ceiling"]:
        return f"not rated yet, between {rated['floor']} and {rated['ceiling']}"
    return "not rated"


def unchecked_facts(row: Mapping[str, Any]) -> list[tuple[str, str]]:
    """One claim of the list as named values, for any format."""
    places, more = row["places"][:_PLACES_SHOWN], len(row["places"]) - _PLACES_SHOWN
    return [
        ("Claim", f"{row['claim_id']}{' (independent club)' if row['source'] == 'independent_club' else ''}"),
        ("Severity", _severity_words(row["severity"])),
        ("Place", (", ".join(places) + (f" and {more} more" if more > 0 else "")) or NOT_RECORDED),
        *((f"Verifier {number}", verifier_words(item)) for number, item in enumerate(row["verifiers"] or (), 1)),
        *((("Verifiers", row["said"]),) if row["verifiers"] is None else ()),
        ("Automatic check", row["reason"] or f"machine check missing; the exact reason is {NOT_RECORDED}"),
    ]


def unchecked_total(rows: Sequence[Mapping[str, Any]]) -> str:
    """Their number for a report's summary."""
    return f"{len(rows)}{' (likely real, not counted as confirmed issues; look at them first)' if rows else ''}"


def unchecked_left_out(document: Mapping[str, Any] | None, rows: Sequence[Mapping[str, Any]]) -> str | None:
    """How many claims with this result are not on the list; ``None`` when all are, or when nobody can tell."""
    if document is None or "counts" not in document or UNCHECKED_LIST not in document:
        return None
    count = sum(part.get(UNCHECKED, 0) for part in document["counts"].values()) - len(rows)
    return (f"{count} more with the same result {'is' if count == 1 else 'are'} not listed here: a duplicate, out of scope, "
            "or refuted by a Lean proof.") if count > 0 else None


def chain_lines(document: Mapping[str, Any]) -> list[str]:
    return [f"attack chain {row['chain_id']}: {'; '.join(map(redact_prose_for_people, row['limitations']))}"
            for row in document["attack_chains"]]


__all__ = ["CHECK_UNREAD", "FILE_NAME", "HEADINGS", "NOTE", "SCHEMA", "TITLE", "UNCHECKED_LIST", "UNCHECKED_NOTE",
           "UNCHECKED_TITLE", "VERIFIER_DISAGREES", "build", "certified", "chain_lines", "needed", "note", "published",
           "summary_lines", "table_rows", "title", "unchecked_facts", "unchecked_left_out", "unchecked_rows",
           "unchecked_total"]
