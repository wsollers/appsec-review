"""Build the record of what was asked and answered, purely from recorded answers, and a readable view of it."""
from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Iterable, Mapping
from dataclasses import asdict
from typing import Any

from .answers import BY_CHOICE, OUTCOMES, Answer
from .library import Library, require
from .selection import Finding, Selection

SCHEMA = "appsec-review/check-coverage/1"
STATEMENT = (
    "This is the minimum that was looked at and what the answers were. It is not proof that a problem is absent. "
    "Every count is limited to the places that were found. An item with a raised problem is an issue only once the "
    "finding is verified; verified findings are in the report, not here.")
CONFIRMATIONS = ("confirmed", "refuted")


class _Tally:
    """The outcomes of a set of due items. They always add up to the number due."""

    def __init__(self) -> None:
        self.due, self.outcomes, self.reasons, self.raised = 0, Counter(), Counter(), Counter()
        self.reach_unknown = 0

    def add(self, answer: Answer, confirmation: str, reach_unknown: bool) -> None:
        self.due += 1
        self.outcomes[answer.outcome] += 1
        if answer.outcome == "not_checked":
            self.reasons[answer.reason] += 1
            self.reach_unknown += reach_unknown and answer.reason == "not_in_sample"
        elif answer.outcome == "problem_found":
            self.raised[confirmation or "raised_not_confirmed"] += 1

    def row(self, where: str) -> dict[str, Any]:
        require(sum(self.outcomes.values()) == self.due, f"{where}: outcomes do not add up to {self.due}")
        require(sum(self.reasons.values()) == self.outcomes["not_checked"], f"{where}: not_checked without a reason")
        return {"due": self.due, "outcomes": {name: self.outcomes[name] for name in OUTCOMES},
                "problem_found": {name: self.raised[name] for name in (*CONFIRMATIONS, "raised_not_confirmed")},
                "not_checked_reasons": dict(sorted(self.reasons.items())),
                "not_in_sample_reachability_unknown": self.reach_unknown,
                "unfinished": sum(count for reason, count in self.reasons.items() if reason not in BY_CHOICE)}


def _split(rows: Mapping[str, _Tally], where: str) -> dict[str, Any]:
    return {name: rows[name].row(f"{where} {name}") for name in sorted(rows)}


def build_coverage(library: Library, selection: Selection, answers: Iterable[Answer], *,
                   findings: Iterable[Finding] = (), confirmations: Mapping[tuple[str, str], str] | None = None,
                   how_found: Mapping[str, str] | None = None,
                   anything_else_missing: Iterable[str] = ()) -> dict[str, Any]:
    """The coverage record.

    ``confirmations`` maps (subject, item) of a ``problem_found`` to the result of verifying its finding; without
    one the claim stays raised, not confirmed. ``how_found`` says for each kind of fact how its places are found
    and what that misses.
    """
    require(library.sha256 == selection.library_sha256, "the selection was made with another card release")
    confirmed = dict(confirmations or {})
    require(set(confirmed.values()) <= set(CONFIRMATIONS), "unknown confirmation")
    settled: dict[tuple[str, str], Answer] = {}
    due_keys = {(row.subject, row.item) for row in selection.due}
    for answer in answers:
        key = answer.subject, answer.item
        require(answer.release == library.sha256, f"{key}: answered with another card release")
        require(key in due_keys, f"{key}: answered but never due")
        require(key not in settled, f"{key}: settled twice")
        settled[key] = answer
    raised = {key for key, answer in settled.items() if answer.outcome == "problem_found"}
    require(set(confirmed) <= raised, "a confirmation without a raised problem")

    total, items, controls = _Tally(), defaultdict(_Tally), defaultdict(_Tally)
    by_component, item_components, control_components = (defaultdict(_Tally), defaultdict(lambda: defaultdict(_Tally)),
                                                         defaultdict(lambda: defaultdict(_Tally)))
    known, final = library.items, {}
    for due in selection.due:
        key = due.subject, due.item
        # An answer reused from elsewhere counts even where the item was not going to be asked.
        answer = settled.get(key) or Answer(
            library.sha256, *key, "not_checked", due.owner, due.left_out or "no_answer", due.detail)
        final[key] = answer
        targets = [total, items[due.item], by_component[due.component], item_components[due.item][due.component]]
        for control in known[due.item].controls:
            targets += [controls[control], control_components[control][due.component]]
        for tally in targets:
            tally.add(answer, confirmed.get(key, ""), due.reach_unknown)

    leads = sorted(findings, key=lambda entry: entry.id)
    all_gaps = {gap for reasons in selection.count_gaps.values() for gap in reasons}
    with_places = {group.card for group in selection.groups}
    asked_controls = {control for card in library.cards for control in card.controls}
    without_card = set(selection.without_card)
    no_card = Counter(entry.component for entry in selection.locations if entry.id in without_card)
    return {
        "schema": SCHEMA, "statement": STATEMENT, "card_release": library.release_id,
        "card_release_sha256": library.sha256, "settings": {
            **asdict(selection.settings), "reviewers_without_cards": list(selection.settings.reviewers_without_cards)},
        "places": {
            "found": len({(entry.component, entry.place) for entry in selection.locations}),
            "locations": len(selection.locations), "locations_without_card": len(selection.without_card),
            "how_found": dict(sorted((how_found or {}).items())),
            "count_gaps": {name: list(reasons) for name, reasons in selection.count_gaps.items()}},
        "total": total.row("total"), "unfinished": _unfinished(selection, final),
        "components": _split(by_component, "component"),
        "cards": [{
            "card": card.id, "title": card.title, "version": card.version, "always_ask": card.always_ask_reason,
            "attack_labels": list(library.attack_labels(card)),
            "items": [{"item": item.id, "owner": item.owner, "question": item.question, "controls": list(item.controls),
                       **items[item.id].row(item.id), "components": _split(item_components[item.id], item.id)}
                      for item in card.items]} for card in library.cards],
        "controls": {control: {**controls[control].row(control),
                               "items": sorted(item.id for item in known.values() if control in item.controls),
                               "components": _split(control_components[control], control)}
                     for control in sorted(asked_controls)},
        "groups": [{**asdict(group), "reasons": list(group.reasons), "count_gaps": list(group.count_gaps),
                    "count_complete": group.count_complete} for group in selection.groups],
        "not_covered": {
            "locations_without_card": dict(sorted(no_card.items())),
            "cards_without_a_place": [card.id for card in library.cards if card.id not in with_places],
            "cards_without_a_place_count_complete": not all_gaps,
            "weaknesses_without_a_card": dict(library.left_out),
            "controls_without_an_item": sorted(library.reference.controls - asked_controls)},
        "anything_else_not_answered": sorted(set(anything_else_missing)),
        "findings": _findings(library, selection, leads, final),
        "look_again": _look_again(library, selection, leads, final),
    }


def _unfinished(selection: Selection, final: Mapping[tuple[str, str], Answer]) -> dict[str, Any]:
    """The items that were to be answered and were not: a named gap that holds nothing back."""
    expected, reasons = Counter(), defaultdict(Counter)
    for due in selection.due:
        key, answer = (due.component, due.subject), final[due.subject, due.item]
        if answer.reason not in BY_CHOICE:
            expected[key] += 1
            if answer.outcome == "not_checked":
                reasons[key][answer.reason] += 1
    total = sum(reasons.values(), Counter())
    return {"items": sum(total.values()), "reasons": dict(sorted(total.items())),
            "checklists": [{"component": key[0], "subject": key[1], "items": sum(found.values()),
                            "expected": expected[key], "reasons": dict(sorted(found.items()))}
                           for key, found in sorted(reasons.items())]}


def _findings(library: Library, selection: Selection, findings: list[Finding],
              final: Mapping[tuple[str, str], Answer]) -> dict[str, Any]:
    """Where the findings lie relative to the cards: the measure of what the cards miss."""
    carded = frozenset().union(*(card.all_cwes for card in library.cards))
    answered = {(subject, item.split(".")[0]) for (subject, item), answer in final.items()
                if answer.outcome != "not_checked"}

    def lies(finding: Finding) -> str:
        cards = {card.id for card in library.cards if finding.cwes & card.all_cwes}
        if any((entry.id, card) in answered for entry in selection.locations if finding.at(entry) for card in cards):
            return "place_and_weakness_answered"
        if finding.cwes & carded:
            return "weakness_has_card_place_not_answered"
        return "no_card_for_weakness"

    rows = [(finding, lies(finding)) for finding in findings]

    def count(chosen: Iterable[tuple[Finding, str]]) -> dict[str, int]:
        found = Counter(where for _, where in chosen)
        return {"total": sum(found.values()), **{name: found[name] for name in (
            "place_and_weakness_answered", "weakness_has_card_place_not_answered", "no_card_for_weakness")}}

    return {"all": count(rows), "verified": count(row for row in rows if row[0].verified),
            "not_verified": count(row for row in rows if not row[0].verified),
            "reviewer_saw_cards": count(row for row in rows if row[0].saw_cards),
            "reviewer_saw_no_cards": count(row for row in rows if not row[0].saw_cards),
            "by_source": {source: count(row for row in rows if row[0].source == source)
                          for source in sorted({finding.source for finding in findings})}}


def _look_again(library: Library, selection: Selection, findings: list[Finding],
                final: Mapping[tuple[str, str], Answer]) -> list[dict[str, Any]]:
    """Items answered without a problem where a finding of the same weakness lies. Both stand as they are."""
    known, homes = library.items, {item.id: card for card in library.cards for item in card.items}
    unproblematic = defaultdict(list)
    for (subject, item), answer in final.items():
        if answer.outcome in ("no_problem_found", "does_not_apply"):
            unproblematic[subject].append((item, answer.outcome))
    out = []
    for location in selection.locations:
        for finding in (entry for entry in findings if entry.at(location)):
            out += [{"finding": finding.id, "verified": finding.verified, "location": location.id, "item": item,
                     "outcome": outcome}
                    for item, outcome in unproblematic[location.id]
                    if finding.cwes & (set(known[item].cwes) or set(homes[item].cwes))]
    return out


_LABELS = {"no_problem_found": "No problem found", "problem_found": "Problem raised", "could_not_tell": "Could not tell",
           "does_not_apply": "Does not apply", "not_checked": "Not checked"}


def _table(head: Iterable[str], rows: Iterable[Iterable[Any]]) -> list[str]:
    head = list(head)
    body = ["| " + " | ".join(str(cell).replace("|", "\\|") for cell in row) + " |" for row in rows]
    return ["| " + " | ".join(head) + " |", "|" + " --- |" * len(head), *body, ""] if body else ["None.", ""]


def _cells(row: Mapping[str, Any]) -> list[Any]:
    raised, cells = row["problem_found"], [row["due"]]
    for name in OUTCOMES:
        cells.append(row["outcomes"][name])
        if name == "problem_found" and row["outcomes"][name]:
            cells[-1] = (f"{raised['raised_not_confirmed']} raised, not confirmed; {raised['confirmed']} confirmed; "
                         f"{raised['refuted']} not upheld")
        elif name == "not_checked" and row["not_checked_reasons"]:
            unknown = row["not_in_sample_reachability_unknown"]
            cells[-1] = f"{cells[-1]} ({', '.join(f'{key} {count}' for key, count in row['not_checked_reasons'].items())}"
            cells[-1] += f"; {unknown} of not_in_sample with reachability unknown)" if unknown else ")"
    return cells


def _not_finished(unfinished: Mapping[str, Any]) -> list[str]:
    if not unfinished["items"]:
        return ["## Not finished", "", "Every checklist that was due has an outcome for each of its questions.", ""]
    by_component: dict[str, list[Mapping[str, Any]]] = defaultdict(list)
    for row in unfinished["checklists"]:
        by_component[row["component"]].append(row)
    out = ["## Not finished", "", f"{unfinished['items']} questions in {len(unfinished['checklists'])} checklists were "
           "due and have no answer. They are a gap in this list. The report does not wait for them.", ""]
    return out + _table(["Component", "Checklists", "No question answered", "Questions without an answer", "Why"], (
        [name, len(rows), sum(row["items"] == row["expected"] for row in rows), sum(row["items"] for row in rows),
         ", ".join(f"{reason} {count}" for reason, count in sorted(
             sum((Counter(row["reasons"]) for row in rows), Counter()).items()))]
        for name, rows in by_component.items()))


def render(record: Mapping[str, Any]) -> str:
    """The stakeholder's view of a coverage record."""
    heads = ["Due", *(_LABELS[name] for name in OUTCOMES)]
    places, missing, found = record["places"], record["not_covered"], record["findings"]
    out = ["# What was checked, at least", "", record["statement"], "",
           f"Card release `{record['card_release']}`. {places['found']} places were found; "
           f"{places['locations_without_card']} of {places['locations']} locations match no card.", ""]
    out += [f"- {name}: {text}" for name, text in places["how_found"].items()]
    out += [f"- The count for `{name}` is incomplete: {'; '.join(reasons)}." for name, reasons in places["count_gaps"].items()]
    out += ["", *_not_finished(record["unfinished"])]
    out += ["## Total and components", "", *_table(["Component", *heads], [
        ["All", *_cells(record["total"])], *([name, *_cells(row)] for name, row in record["components"].items())])]
    out += ["## Questions", ""]
    for card in record["cards"]:
        due = [item for item in card["items"] if item["due"]]
        if due:
            out += [f"### {card['title']}", "", *_table(["Question", "Answered by", *heads], (
                [item["question"], "tool" if item["owner"] == "tool" else "reviewer", *_cells(item)] for item in due))]
    out += ["## OWASP controls", "", "A control is listed when at least one question asks about it. The questions may "
            "cover only a part of the control.", "", *_table(["Control", *heads], (
                [name, *_cells(row)] for name, row in record["controls"].items() if row["due"]))]
    out += ["## Left out because of size or sampling", "", *_table(
        ["Card", "Component", "Places", "In the target", "Places not asked", "Of these with reachability unknown",
         "Setting", "Count"], (
            [group["card"], group["component"], group["places"], group["places_in_target"], group["places_left_out"],
             group["places_left_out_reach_unknown"], group["setting"],
             "complete" if group["count_complete"] else "incomplete: " + "; ".join(group["count_gaps"])]
            for group in record["groups"] if group["places_left_out"]))]
    out += ["## Not covered by a question", "",
            f"- Cards for which no place was found: {', '.join(missing['cards_without_a_place']) or 'none'}."
            + ("" if missing["cards_without_a_place_count_complete"]
               else " The search was incomplete, so this does not show that there is none."),
            f"- OWASP controls without a question: {len(missing['controls_without_an_item'])}.",
            f"- Locations without a card: {sum(missing['locations_without_card'].values())}.",
            f"- Checklists without a reply to 'anything else': {len(record['anything_else_not_answered'])}.", "",
            *_table(["Weakness without a card", "Why"], missing["weaknesses_without_a_card"].items())]
    out += ["## Findings and the questions", "", "How findings from every source lie relative to the questions. "
            "Findings that no card covers show what the questions miss.", "", *_table(
                ["Findings", "Total", "Place and weakness answered", "Weakness has a card, place not answered",
                 "No card for the weakness"], ([name.replace("_", " "), *found[name].values()] for name in (
                     "all", "verified", "not_verified", "reviewer_saw_cards", "reviewer_saw_no_cards")))]
    out += ["## Answers to look at again", "", "A finding lies where the question was answered without a problem. "
            "Neither was changed.", "", *_table(["Finding", "State", "Location", "Item"], (
                [row["finding"], "verified" if row["verified"] else "not verified", row["location"], row["item"]]
                for row in record["look_again"]))]
    return "\n".join(out).rstrip() + "\n"
