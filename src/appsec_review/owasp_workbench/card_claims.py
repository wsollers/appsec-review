"""Check what the check cards raised: each claim goes through the review of a control failure before it counts.

A ``problem_found`` answer stands for the assessor's verdict of one question. The independent reviewer gets the
same question and source without that answer. Only an agreed failure changes the result of its control.
"""
from __future__ import annotations

from collections import defaultdict
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any

from appsec_review.check_cards.answers import Answer
from appsec_review.check_cards.library import Library, load_library
from appsec_review.config.owasp import OwaspSettings
from .card_checks import Plan, Run
from .containment import containable_failure, error_text
from .engine import build_finding_packages
from .evidence import EvidenceResolver
from .obligations import CARD_RECOGNISER, CARDS, Procedure, instantiate, source_language
from .standards import digest

NO_QUESTION = "unsupported_missing_evidence"  # the outcome of a control that applies and has no question
NO_CONTROL = "the item belongs to no control that this review assesses for the component"
BOUNDED = "the place is longer than one source excerpt, so a claim about it cannot be reviewed as a whole"
NOT_RAISED_AGAIN = "the source did not resolve to one complete subject for the review"


@lru_cache(maxsize=1)
def _library() -> Library:
    return load_library()


@lru_cache(maxsize=1)
def _items() -> Mapping[str, tuple[Any, str]]:
    return {item.id: (item, str(card.version)) for card in _library().cards for item in card.items}


def recogniser(item: str) -> str:
    return f"{CARD_RECOGNISER}{item}/{_items()[item][1]}"


def card_procedure(control: Mapping[str, Any], name: str, language: str) -> Procedure | None:
    """The question of a card item as a procedure of one of its controls, or None if the item does not name it."""
    item_id, _, version = name.removeprefix(CARD_RECOGNISER).partition("/")
    item, current = _items().get(item_id, (None, ""))
    native = str(control.get("id", control.get("control_id")))
    if item is None or version != current or native not in (*item.controls, *item.partial):
        return None
    return Procedure(
        family=str(control.get("family", control.get("standard"))), version=str(control["version"]), control=native,
        control_text=str(control.get("text", "")), upstream_commit=f"check-cards:{_library().sha256}",
        invariant=item.question, recognizer=name,
        subject_scope="The one function that is shown. The question is about one part of the control, not all of it.",
        prerequisites=(f"Look up in the source: {', '.join(item.facts)}.",),
        support=item.ruled_out, contradiction=item.problem, effective_control_questions=(item.question,),
        satisfied=(f"The source shows what rules the problem out: {item.ruled_out}",),
        not_satisfied=(f"The source shows the problem itself: {item.problem}",),
        cannot_verify=("The source that is shown and can be looked up leaves the question open: name what is missing.",),
        static_limits=("An answer says nothing about the rest of the control or about other places.",),
        language=language)


@dataclass(frozen=True, slots=True)
class Claim:
    place: str
    component: str
    item: str
    control: str
    row_id: str
    answer: Answer
    others: tuple[str, ...]  # further controls of the item at this place; the claim is checked once


@dataclass(frozen=True, slots=True)
class ClaimResults:
    confirmations: Mapping[tuple[str, str], str]  # (place, item) -> confirmed | refuted
    rows: tuple[Mapping[str, Any], ...] = ()  # reviewed rows of the claims, to merge into the rows of the controls
    unreviewed: Mapping[tuple[str, str], str] = field(default_factory=dict)  # (place, item) -> why
    attempts: tuple[Mapping[str, Any], ...] = ()
    receipts: tuple[str, ...] = ()
    claims: tuple[Claim, ...] = ()


def packages_by_control(packages: Mapping[str, Sequence[Mapping[str, Any]]]) -> dict[tuple[str, str], Mapping[str, Any]]:
    """The normal package of each component and control; those of a question set have rows of their own."""
    return {(item["component"]["component_id"], item["control"]["id"]): item
            for members in packages.values() for item in members if not item.get("question_set")}


def packages_of_unasked(rows: Sequence[Mapping[str, Any]], controls: Sequence[Mapping[str, Any]],
                        classifications: Sequence[Mapping[str, Any]], library: Library, *,
                        retrieval_manifest: Mapping[str, Any]) -> dict[tuple[str, str], Mapping[str, Any]]:
    """An empty package for each control that no question asks about, so that a claim under it can be reviewed.

    Such a control applies to the component; only a recogniser or a reviewed question for it is missing. A control
    that does not apply gets none.
    """
    named = {control for item in library.items.values() for control in (*item.controls, *item.partial)}
    chosen = [row for row in rows if row["outcome"] == NO_QUESTION and row["control_id"] in named
              and not row.get("question_set")]
    if not chosen:
        return {}
    batch = {"batch_id": "cards", "row_ids": [row["row_id"] for row in chosen],
             "required_tools": sorted({tool for row in chosen for tool in row["required_tools"]})}
    return packages_by_control({"cards": build_finding_packages(
        batch, rows, controls, classifications, (), retrieval_manifest=retrieval_manifest,
        assessment_mode="assessment")})


def claims_of(todo: Plan, answers: Iterable[Answer],
              by_control: Mapping[tuple[str, str], Mapping[str, Any]]) -> tuple[list[Claim], dict[tuple[str, str], str]]:
    """The claims with the control each is checked under, and why the others cannot be checked."""
    library, items = todo.library, todo.library.items
    places = {place.id: place for place in todo.selection.locations}
    claims, unplaced = [], {}
    for answer in answers:
        if answer.outcome != "problem_found" or (answer.subject, answer.item) in todo.confirmed:
            continue
        key, place, item = (answer.subject, answer.item), places.get(answer.subject), items[answer.item]
        if place is None:
            unplaced[key] = NO_CONTROL
            continue
        named = [control for control in (*item.controls, *item.partial)
                 if (place.component, control) in by_control
                 and library.control_applies(control, place.facts, place.language)]
        if not named:
            unplaced[key] = NO_CONTROL
        elif not todo.found.places[place.id].whole:
            unplaced[key] = BOUNDED
        else:
            claims.append(Claim(place.id, place.component, answer.item, named[0],
                                str(by_control[place.component, named[0]]["row_id"]), answer, tuple(named[1:])))
    return sorted(claims, key=lambda item: (item.place, item.control, item.item)), unplaced


def _package(claims: Sequence[Claim], template: Mapping[str, Any], record: Mapping[str, Any], function: str,
             batch_id: str) -> dict[str, Any]:
    """The package of one control at one place, with one question for each claim."""
    ref, control = record["reference"], template["control"]
    path = ref["locator"]["path"]
    asked = {recogniser(item.item): sorted({line for cited in item.answer.citations
                                            for line in range(cited.lines[0], cited.lines[1] + 1)}) for item in claims}
    marked = {**record, "component_id": claims[0].component, "question_set": {
        "name": CARDS, "asks": asked, "function": function}}
    row = {"row_id": claims[0].row_id, "control_identity": control["identity"], "component_id": claims[0].component,
           "run_id": ref["run_id"], "target_id": ref["target_snapshot"], "evidence_mode": "static_source",
           "question_set": CARDS}
    questions = []
    for claim in claims:
        rule = card_procedure(control, recogniser(claim.item), source_language(path) or "other")
        questions += [{**item, "claim_item": claim.item} for item in instantiate(
            control, row, [marked], max_subjects=1, rules=(rule,)) if item["supported"]] if rule else []
    return {**{key: value for key, value in template.items() if key not in {
        "guidance", "guidance_by_role", "known_callers", "call_context"}}, "batch_id": batch_id,
        "package_id": digest([template["package_id"], batch_id]), "question_set": CARDS,
        "evidence_references": [marked], "proof_obligations": questions}


def _said(question: Mapping[str, Any], claim: Claim, reference: Mapping[str, Any]) -> dict[str, Any]:
    cited = ", ".join(f"{item.path}:{item.lines[0]}-{item.lines[1]}" for item in claim.answer.citations)
    return {"obligation_id": question["obligation_id"], "subject_id": question["subject_id"],
            "outcome": "not_satisfied", "rationale": f"check card {claim.item} at {cited}: {claim.answer.detail}",
            "supporting": [], "contradictory": [dict(reference)], "assumptions": [], "evidence_requests": [],
            "hypotheses": [], "limitations": [
                f"the same problem bears on {name}, which was not reviewed for it" for name in claim.others]}


def verify_claims(todo: Plan, claims: Sequence[Claim], *, repository_root: Path, run_root: Path,
                  resolver: Callable[[], EvidenceResolver], settings: OwaspSettings, model: str,
                  by_control: Mapping[tuple[str, str], Mapping[str, Any]], assignment: Mapping[str, Any],
                  review: Callable[..., Mapping[str, Any]],
                  run: Run = lambda work, items: [work(item) for item in items]) -> ClaimResults:
    """Send the claims of each place to ``review`` (``assessment.run_batch`` with the job's profiles).

    ``resolver`` gives each place its own; ``model`` wrote the claims, so the reviewer has to be another one.
    """
    from .assessment import TURN_SCHEMA, prepare_guidance

    groups: dict[str, list[Claim]] = defaultdict(list)
    for claim in claims:
        groups[claim.place].append(claim)

    def check(place: str) -> Mapping[str, Any]:
        members, entry, own = groups[place], todo.found.places[place], resolver()
        batch_id = f"cards-{digest([place, [item.item for item in members]])[:16]}"
        batch = {"batch_id": batch_id, "fingerprint": digest([batch_id, todo.library.sha256]),
                 "assignment": dict(assignment)}
        record = own.materialize(entry.identity, component_id=members[0].component, locator=entry.locator)
        by_row: dict[str, list[Claim]] = defaultdict(list)
        for item in members:
            by_row[item.control].append(item)
        packages = [_package(items, by_control[items[0].component, control], record, entry.function, batch_id)
                    for control, items in by_row.items()]
        by_item = {item.item: item for item in members}
        proposed, written = [], {}
        for package in packages:
            asked = [(question, by_item[question.pop("claim_item")]) for question in package["proof_obligations"]]
            proposed.append({"row_id": package["row_id"], "obligations": [
                _said(question, claim, record["reference"]) for question, claim in asked]})
            written[package["row_id"]] = {question["obligation_id"]: {"asked": [model], "served": [model]}
                                          for question, _ in asked}
        packages = [item for item in packages if item["proof_obligations"]]
        if not packages:
            return {"results": []}
        pins = prepare_guidance(repository_root, run_root, batch, settings.review_flow)
        packages = [{**item, "guidance": pins["control_assessor"], "guidance_by_role": pins} for item in packages]
        return review(batch=batch, packages=packages, resolver=own, worker_result={
            "status": "succeeded", "attempts": [], "review_flow": settings.review_flow.value,
            "row_status": {item["row_id"]: "succeeded" for item in packages}, "answered_by": written,
            "proposal": {"schema": TURN_SCHEMA, "action": "final", "results": [
                item for item in proposed if item["obligations"]]}})

    def contained(place: str) -> tuple[str, Mapping[str, Any] | None, str]:
        try:
            return place, check(place), ""
        except Exception as error:
            if not containable_failure(error):
                raise
            return place, None, f"the review failed: {error_text(error)}"

    confirmations, unreviewed, rows, attempts, receipts = {}, {}, [], [], []
    for place, value, failed in run(contained, sorted(groups)):
        seen = {}
        for row in (value or {}).get("results", ()):
            rows.append(row)
            for item in row["obligations"]:
                name = str(item["obligation"]["procedure"]["recognizer"])
                seen[name.removeprefix(CARD_RECOGNISER).partition("/")[0]] = item
        reviewer = (value or {}).get("independent_review") or {}
        attempts += reviewer.get("attempts") or ()
        receipts += reviewer.get("receipts") or ()
        for claim in groups[place]:
            item = seen.get(claim.item)
            if item is None:
                unreviewed[place, claim.item] = failed or NOT_RAISED_AGAIN
            elif item.get("final_outcome") == "not_satisfied" and item.get("disposition") == "independently_assessed":
                confirmations[place, claim.item] = "confirmed"
            elif (item.get("independent_assessment") or {}).get("outcome") in {"satisfied", "not_applicable"}:
                confirmations[place, claim.item] = "refuted"
            else:
                unreviewed[place, claim.item] = "the reviewer could not decide it"
    return ClaimResults(confirmations, tuple(rows), unreviewed, tuple(attempts), tuple(dict.fromkeys(receipts)),
                        tuple(claims))


_LISTS = ("obligations", "observations", "disagreements", "evidence_used", "limitations", "gaps")


def merge_rows(results: Sequence[Mapping[str, Any]], claimed: Iterable[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """The rows of the controls with what the review said about the claims.

    An agreed failure makes its control fail. Any other outcome is kept beside the row and leaves its verdict alone.
    """
    extra: dict[str, list[Mapping[str, Any]]] = defaultdict(list)
    for row in claimed:
        extra[row["row_id"]].append(row)
    merged = []
    for row in results:
        value = dict(row)
        for claim in extra.get(row["row_id"], ()):
            agreed = any(item.get("final_outcome") == "not_satisfied"
                         and item.get("disposition") == "independently_assessed" for item in claim["obligations"])
            value |= {key: [*value.get(key, ()), *(item for item in claim.get(key, ())
                                                   if item not in value.get(key, ()))] for key in _LISTS}
            if agreed:
                value |= {"status": "not_satisfied", "verification_status": "independently_assessed",
                          "lead_eligible": True}
        merged.append(value)
    return merged


def rows_of_unasked(rows: Sequence[Mapping[str, Any]], claimed: Iterable[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """The results of controls that had no question of their own and that an agreed failure of a claim decides.

    A claim that was not agreed on decides nothing: its control stays not assessed, and the coverage record has it.
    """
    unasked = {row["row_id"] for row in rows if row["outcome"] == NO_QUESTION}
    found: dict[str, list[Mapping[str, Any]]] = defaultdict(list)
    for row in claimed:
        if row["row_id"] in unasked:
            found[row["row_id"]].append(row)
    started = [{**claims[0], **{key: [] for key in _LISTS}, "status": "not_assessed",
                "coverage_completeness": "unresolved"} for _, claims in sorted(found.items())]
    return [row for row in merge_rows(started, (item for claims in found.values() for item in claims))
            if row["status"] == "not_satisfied"]

