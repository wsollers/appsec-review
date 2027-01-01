"""What the check cards covered in a control assessment: the coverage record, the named gaps and the cost."""
from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Iterable, Mapping
from typing import Any

from appsec_review.check_cards.answers import BY_CHOICE
from appsec_review.check_cards.coverage import build_coverage

from .card_checks import CardAnswers, Plan
from .card_claims import ClaimResults

Scope = set[tuple[str, str]]  # (component, control)
_COUNTED = {
    "functions": "{} place(s) are whole functions.",
    "parts_of_long_functions": "{} place(s) are parts of functions that are longer than one source excerpt.",
    "lines_outside_functions": "{} place(s) are lines outside any known function.",
    "facts_of_other_source": "{} fact(s) lie in source that is not first-party or not in a reviewed component.",
    "facts_about_a_whole_file": "{} fact(s) concern a whole file and made no place.",
    "facts_without_lines": "{} fact(s) have no source lines and made no place.",
}


def coverage(todo: Plan, asked: CardAnswers, checked: ClaimResults) -> dict[str, Any]:
    return build_coverage(
        todo.library, todo.selection, asked.answers, shown=asked.shown, findings=asked.findings,
        confirmations={**dict.fromkeys(todo.confirmed, "confirmed"), **checked.confirmations},
        how_found={name: _COUNTED.get(name, f"{name}: {{}}").format(count)
                   for name, count in todo.found.how_found.items()},
        anything_else_missing=asked.anything_else_missing)


def gaps(todo: Plan, asked: CardAnswers, checked: ClaimResults,
         unplaced: Mapping[tuple[str, str], str]) -> dict[str, Scope]:
    """Everything the cards were to settle and did not, by reason, with the components and controls it concerns."""
    library, items = todo.library, todo.library.items
    places = {place.id: place for place in todo.selection.locations}
    final = {(answer.subject, answer.item): answer for answer in asked.answers}

    def scope(component: str, item: str, subject: str) -> Scope:
        place = places.get(subject)
        names = [control for control in (*items[item].controls, *items[item].partial)
                 if place is None or library.control_applies(control, place.facts, place.language)]
        return {(component, control) for control in names} or {(component, "")}

    open_items: dict[tuple[str, str], list[Any]] = defaultdict(list)
    for due in todo.selection.due:
        answer = final.get((due.subject, due.item))
        reason = due.left_out or "no_answer" if answer is None else answer.reason
        if (answer is None or answer.outcome == "not_checked") and reason not in BY_CHOICE:
            detail = (due.detail if answer is None else answer.detail) if reason == "limit" else ""
            open_items["" if due.owner == "tool" else due.card, f"{reason} ({detail})" if detail else reason].append(due)
    out: dict[str, Scope] = {}
    for (card, reason), rows in sorted(open_items.items()):
        # Source that several components own is one place; its questions count in each of them.
        where = {row.subject: (place.place, place.source_sha256) if (place := places.get(row.subject)) else row.subject
                 for row in rows}
        text = (f"check card {card}: {len(rows)} question(s) at {len(set(where.values()))} place(s) not checked: {reason}"
                if card else
                f"check cards: {len(rows)} question(s) for build tools not checked: this job reads no tool results")
        if card and reason.startswith("limit"):
            items_of = Counter(row.component for row in rows)
            places_of = Counter(component for component, _ in {(row.component, row.subject) for row in rows})
            text += " - " + ", ".join(f"{component}: {items_of[component]} question(s) at {places_of[component]} place(s)"
                                      for component in sorted(items_of))
        out[text] = {pair for row in rows for pair in scope(row.component, row.item, row.subject)}
    for component, reasons in todo.found.gaps.items():
        for reason in reasons:
            out.setdefault(f"check cards: places may be missing: {reason}", set()).update(
                () if component == "*" else {(component, "")})

    cards = {item.id: card.id for card in library.cards for item in card.items}
    unreviewed: dict[tuple[str, str], list[tuple[str, str]]] = defaultdict(list)
    for (subject, item), why in {**unplaced, **checked.unreviewed}.items():
        unreviewed[cards[item], why].append((subject, item))
    for (card, why), keys in sorted(unreviewed.items()):
        out[f"check card {card}: {len(keys)} problem(s) raised and not verified: {why}"] = {
            pair for subject, item in keys for pair in scope(
                places[subject].component if subject in places else subject.removeprefix("component:"), item, subject)}
    if asked.notes:
        out[f"check cards: {len(asked.notes)} concern(s) recorded besides the checklist questions; nobody verified them"] = {
            (component, "") for note in asked.notes for component in note["components"]}
    return out


def tokens(attempts: Iterable[Mapping[str, Any]]) -> dict[str, int]:
    """Calls that were sent and what the providers reported for them."""
    total: Counter[str] = Counter(calls=0, input_tokens=0, output_tokens=0, calls_without_usage=0)
    for attempt in attempts:
        if not attempt.get("dispatched"):
            continue
        used = [attempt.get(f"{name}_tokens_reported", attempt.get(f"{name}_tokens")) for name in ("input", "output")]
        total["calls"] += 1
        total["calls_without_usage"] += None in used
        total["input_tokens"] += used[0] or 0
        total["output_tokens"] += used[1] or 0
    return dict(total)


def summary(todo: Plan, asked: CardAnswers, checked: ClaimResults, record: Mapping[str, Any]) -> dict[str, Any]:
    verdicts = Counter(checked.confirmations.values())
    return {
        "card_release": todo.library.release_id, "places": len(todo.selection.locations), **asked.calls,
        "total": record["total"], "unfinished_items": record["unfinished"]["items"],
        "claims": {"sent_to_review": len(checked.claims), "confirmed": verdicts["confirmed"],
                   "refuted": verdicts["refuted"], "not_decided": len(checked.unreviewed)},
        "concerns_besides_the_questions": len(asked.notes), "controls_without_a_place": record["not_covered"][
            "controls_without_a_place"],
        "cost": {"cards": tokens(asked.attempts), "claim_reviews": tokens(checked.attempts)}}
