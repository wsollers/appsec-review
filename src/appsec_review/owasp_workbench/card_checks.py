"""Ask the check cards after the control assessment: what is due, the free reading, the checklist and its answers.

The order is fixed. A place counts as read when the assessor's sealed final answer covers it. A place that no
control question covers gets a free reading of its own, sealed before any card is shown. Only then is the checklist
sent. Whatever comes back settles the items and changes nothing that was accepted before.
"""
from __future__ import annotations

from collections import defaultdict
from collections.abc import Callable, Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass, replace
from functools import cached_property
import hashlib
import json
from pathlib import Path
import subprocess
import time
from typing import Any

from appsec_review.check_cards.answers import (
    ANSWERS_SCHEMA, Answer, BatchLimits, Citation, FirstReading, PlaceEvidence, Question, Shown, build_questions,
    settle, settle_tools,
)
from appsec_review.check_cards.library import Library
from appsec_review.check_cards.mapping import CardMapping, ProcedureResult, reuse
from appsec_review.check_cards.selection import Finding, Location, Selection, Settings, limited, select
from appsec_review.config.owasp import OwaspSettings, ReviewFlow
from appsec_review.guidance.compose import render_prompt
from appsec_review.inference import Infer, ReviewModelRequest
from appsec_review.inference.cyber_filter import (
    is_cyber_refusal_exception, is_json_embedded_cyber_refusal, is_refused_answer,
)
from appsec_review.inference.errors import (
    CopilotRoutingError, ExecutionLimit, ModelOutputError, ProviderError, failure_category, is_system_fault,
)
from appsec_review.inference.execution import CallContext, Execution
from appsec_review.inference.recording import recorded
from appsec_review.observability import PipelineLog
from appsec_review.runtime import execution_safety as safety
from appsec_review.threat_model.reference import Reference
from .batching import estimate_tokens
from .card_places import CardPlaces, Reach, card_places
from .containment import containable_failure, error_text
from .evidence import EvidenceResolver, redact
from .guidance import compose, pin_bundle
from .standards import canonical_json, digest

READING_SCHEMA = "appsec-review/owasp-card-reading/1"
RECEIPT_SCHEMA = "appsec-review/owasp-card-receipt/1"
ROLE = "control_assessor"
# Room for the findings of one place in a free reading, so that a reply does not run into the output limit.
READING_TOKENS = 400
MAX_TEXT_CHARS = 600
Run = Callable[[Callable[[Any], Any], Sequence[Any]], Iterable[Any]]

_READING_QUESTION = (
    "Read each place and record every security problem that its source shows, of any kind. No list of questions is "
    "given on purpose: say what you find.")
_READING_CONTRACT = {
    "schema": READING_SCHEMA,
    "places": [{"place": "the place's name", "findings": [{"summary": "the problem and why it is one",
                                                          "lines": ["first line", "last line"]}]}],
    "rules": [
        "Give exactly one row for every place, with an empty list when you find nothing.",
        "Cite the line numbers that are printed before the source.",
        "Say what the source shows. What you cannot see is not a problem you found.",
    ],
}
_CHECKLIST_QUESTION = (
    "You have already read these places and recorded what you found. Now answer the checklist for each of them from "
    "the source that is shown.")


@dataclass(frozen=True, slots=True)
class Asked:
    """One control question of the assessment at a place, with what became of it."""
    row_id: str
    obligation_id: str
    key: str  # "<control> <recogniser>", as the mapping names it
    path: str
    lines: tuple[int, int]
    source_sha256: str
    state: str  # answered | refused | set_aside | open
    result: Mapping[str, Any] | None = None
    receipts: tuple[str, ...] = ()

    def covers(self, place: Location) -> bool:
        return (self.path == place.path and self.source_sha256 == place.source_sha256
                and self.lines[0] <= place.lines[0] and place.lines[1] <= self.lines[1])


@dataclass(frozen=True, slots=True)
class Asking:
    """What is really read and sent. The prompts name no component, so an answer holds for every owner of the source."""
    selection: Selection  # each piece of source once, with the items that are open for any of its owners
    owners: Mapping[str, tuple[str, ...]]  # the places, one for each component, that an entry of it stands for


@dataclass(frozen=True)
class Plan:
    """What the cards ask in one run, before any call is made."""
    library: Library
    found: CardPlaces
    selection: Selection
    questions: Mapping[str, tuple[Asked, ...]]  # the control questions that cover a place
    settled: Mapping[str, Mapping[str, Answer]]  # reused, or not to be asked again
    shown: Mapping[str, tuple[Shown, ...]]  # source the reused answers were given
    confirmed: frozenset[tuple[str, str]]  # reused failures that both reviewers agreed on

    @property
    def answered(self) -> dict[str, frozenset[str]]:
        return {place: frozenset(items) for place, items in self.settled.items()}

    def to_ask(self, place: str) -> tuple[str, ...]:
        return tuple(item for item in self.selection.asked(place) if item not in self.settled.get(place, {}))

    @cached_property
    def once(self) -> Asking:
        """The places to ask, with source that several components own only once."""
        shared: dict[tuple, list[Location]] = defaultdict(list)
        for place in self.selection.locations:
            if self.to_ask(place.id):
                shared[place.place, place.source_sha256].append(place)
        first = {min(place.id for place in places): places for places in shared.values()}
        stands_for = {place.id: name for name, places in first.items() for place in places}
        component = {place.id: place.component for place in self.selection.locations if place.id in first}
        rows: dict[tuple[str, str], Any] = {}
        for row in self.selection.due:
            name = stands_for.get(row.subject)
            if name and row.owner == "inference" and row.item in self.to_ask(row.subject):
                rows.setdefault((name, row.item), replace(row, subject=name, component=component[name]))
        order = {item: number for number, item in enumerate(self.library.items)}
        return Asking(
            replace(self.selection, locations=tuple(place for place in self.selection.locations if place.id in first),
                    due=tuple(sorted(rows.values(), key=lambda row: (row.subject, order[row.item])))),
            {name: tuple(sorted(place.id for place in places)) for name, places in first.items()})


@dataclass(frozen=True, slots=True)
class CardAnswers:
    answers: tuple[Answer, ...]
    shown: Mapping[str, tuple[Shown, ...]]
    findings: tuple[Finding, ...]  # raised outside the items; nobody has verified them
    notes: tuple[Mapping[str, Any], ...]  # the text of those findings
    anything_else_missing: tuple[str, ...]
    unmatched: int
    attempts: tuple[Mapping[str, Any], ...]
    receipts: tuple[str, ...]
    calls: Mapping[str, int]


def control_questions(packages: Mapping[str, Sequence[Mapping[str, Any]]], batch_results: Iterable[Mapping[str, Any]],
                      results: Iterable[Mapping[str, Any]]) -> dict[str, list[Asked]]:
    """Every control question of the run by component, with its accepted result or why it has none."""
    workers = {str(item.get("batch_id")): item.get("worker") or {} for item in batch_results}
    accepted = {row["row_id"]: {str(item["obligation"]["obligation_id"]): item for item in row.get("obligations", ())
                                if isinstance(item.get("obligation"), Mapping)} for row in results}
    found: dict[str, list[Asked]] = defaultdict(list)
    for batch_id, members in packages.items():
        worker = workers.get(batch_id, {})
        for package in members:
            row = package["row_id"]
            answered = (worker.get("answered_by") or {}).get(row, {})
            set_aside = ((worker.get("first_pass") or {}).get("set_aside") or {}).get(row, {})
            for item in package["proof_obligations"]:
                locator = (item.get("subject") or {}).get("locator") or {}
                lines = locator.get("lines") or ()
                if not item.get("procedure") or len(lines) != 2 or not (item.get("supported") or item.get("not_asked")):
                    continue
                identity, result = item["obligation_id"], accepted.get(row, {}).get(item["obligation_id"])
                refused = answered.get(identity, {}).get("refused") or (result and is_refused_answer(result))
                state = ("refused" if refused else "set_aside" if identity in set_aside or item.get("not_asked")
                         else "answered" if identity in answered and result else "open")
                found[package["component"]["component_id"]].append(Asked(
                    row, identity, f"{item['procedure']['control']} {item['procedure']['recognizer']}",
                    str(locator.get("path")), (int(lines[0]), int(lines[1])), str(locator.get("file_sha256")), state,
                    result if state == "answered" else None, tuple(worker.get("receipts") or ())))
    return dict(found)


def _result(asked: Asked) -> ProcedureResult | None:
    result = asked.result or {}
    outcome = result.get("final_outcome")
    if outcome not in {"satisfied", "not_satisfied"} or result.get("disposition") != "independently_assessed":
        return None
    cited = []
    for reference in result.get("supporting" if outcome == "satisfied" else "contradictory") or ():
        locator = reference.get("locator") or {}
        if locator.get("path") == asked.path and len(locator.get("lines") or ()) == 2:
            cited.append(Citation(asked.path, (int(locator["lines"][0]), int(locator["lines"][1]))))
    within = tuple(item for item in cited if asked.lines[0] <= item.lines[0] and item.lines[1] <= asked.lines[1])
    return ProcedureResult(str(outcome), within, asked.source_sha256, (Shown(asked.path, asked.lines),))


def _not_again(library: Library, mapping: CardMapping, selection: Selection, place: Location,
               questions: Sequence[Asked]) -> dict[str, Answer]:
    """The items whose question was refused or set aside here. One that asks for another control too stays open."""
    found: dict[str, Answer] = {}
    for state, reason in (("refused", "refusal"), ("set_aside", "set_aside")):
        for asked in questions:
            entry = mapping.procedures.get(asked.key)
            if asked.state != state or entry is None:
                continue
            control = asked.key.split(" ")[0]
            for item in (*entry.satisfied, *entry.failed, *entry.part):
                others = {name for name in (*library.items[item].controls, *library.items[item].partial)
                          if name != control and library.control_applies(name, place.facts, place.language)}
                if item in selection.asked(place.id) and not others and item not in found:
                    found[item] = Answer(library.sha256, place.id, item, "not_checked", "inference", reason,
                                         f"the question of {asked.key}", source_sha256=place.source_sha256)
    return found


def plan(resolver: EvidenceResolver, library: Library, mapping: CardMapping, catalog: Reference, *,
         settings: OwaspSettings, packages: Mapping[str, Sequence[Mapping[str, Any]]],
         batch_results: Sequence[Mapping[str, Any]], results: Sequence[Mapping[str, Any]],
         components: Iterable[str] | None = None, reach: Reach | None = None,
         count_gaps: Mapping[str, Iterable[str]] | None = None, asvs_level: int = 2,
         assessed: Collection[tuple[str, str]] | None = None) -> Plan:
    """The places, the items due at each and the ones that already have an answer. Makes no model call.

    ``assessed`` holds the (component, control) pairs that the run assesses. When a limit acts, those without an
    answered control question come first. Without it every control of a card counts as assessed in every component.
    """
    found = card_places(resolver, library, catalog, components=components, reach=reach)
    asked = control_questions(packages, batch_results, results)
    gaps: dict[str, set[str]] = defaultdict(set)
    for source in (found.gaps, count_gaps or {}):
        for name, reasons in source.items():
            gaps[name].update(reasons)
    failures = [Finding(item.obligation_id, "owasp", component=component, path=item.path, lines=item.lines,
                        verified=item.result.get("disposition") == "independently_assessed")
                for component, items in asked.items() for item in items
                if item.result and item.result.get("final_outcome") == "not_satisfied"]
    selection = select(library, found.locations, findings=failures, count_gaps=gaps, settings=Settings(
        review_level=asvs_level))
    by_file: dict[tuple[str, str], list[Asked]] = defaultdict(list)
    for component, items in asked.items():
        for item in items:
            by_file[component, item.path].append(item)
    questions, settled, shown, confirmed = {}, {}, {}, set()
    for place in selection.locations:
        here = tuple(item for item in by_file.get((place.component, place.path), ()) if item.covers(place))
        if not here or not selection.asked(place.id):
            continue
        questions[place.id] = here
        accepted: dict[str, ProcedureResult] = {}
        for item in here:
            result = _result(item)
            # A failure is never hidden by another answer to the same question.
            if result and item.key in mapping.procedures and (
                    item.key not in accepted or result.outcome == "not_satisfied"):
                accepted[item.key] = result
        reused = {answer.item: answer for answer in reuse(library, mapping, selection, place.id, accepted)}
        settled[place.id] = {**_not_again(library, mapping, selection, place, here), **reused}
        if reused:
            shown[place.id] = tuple(dict.fromkeys(piece for result in accepted.values() for piece in result.shown))
        confirmed |= {(place.id, item) for item, answer in reused.items() if answer.outcome == "problem_found"}
    if settings.check_cards.max_places:
        if assessed is None:
            assessed = {(component, control) for component in {place.component for place in selection.locations}
                        for item in library.items.values() for control in (*item.controls, *item.partial)}
        answered = {(component, item.key.split(" ")[0]) for component, items in asked.items() for item in items
                    if item.state == "answered"}
        selection = limited(library, selection, settings.check_cards.max_places, answered=settled,
                            open_controls=set(assessed) - answered,
                            places_per_control=settings.check_cards.min_places_per_control)
    return Plan(library, found, selection, questions, settled, shown, frozenset(confirmed))


def _numbered(excerpt: str, first: int) -> str:
    return "\n".join(f"{number}: {line}" for number, line in enumerate(excerpt.split("\n"), first))


def assessor_reading(run_root: Path, place: str, questions: Sequence[Asked]) -> tuple[FirstReading, tuple[str, ...]] | None:
    """What the assessor recorded at this place, from the sealed receipts of its final answer."""
    wanted = {item.obligation_id: item.key.split(" ")[0] for item in questions if item.state == "answered"}
    said, used = [], []
    for receipt in dict.fromkeys(name for item in questions if item.state == "answered" for name in item.receipts):
        sealed = json.loads((run_root / receipt).read_text(encoding="utf-8"))
        rows = [item for row in (sealed.get("proposal") or {}).get("results", ()) for item in row.get("obligations", ())
                if item.get("obligation_id") in wanted and not is_refused_answer(item)]
        if rows:
            used.append(receipt)
            said += [f"{wanted[item['obligation_id']]} {item.get('outcome')}: {item.get('rationale')}" for item in rows]
    return (FirstReading(place, ROLE, tuple(sorted(said))), tuple(used)) if used else None


def free_reading(run_root: Path, receipt: str, place: str) -> FirstReading:
    """The reading of a card-only place, made from its sealed file and from nothing else."""
    sealed = json.loads((run_root / receipt).read_text(encoding="utf-8"))
    if sealed.get("schema") != RECEIPT_SCHEMA or sealed.get("kind") != "free_reading" or place not in sealed["places"]:
        raise ValueError(f"{receipt} is not the sealed free reading of {place}")
    return FirstReading(place, ROLE, tuple(
        f"lines {item['lines'][0]}-{item['lines'][1]}: {item['summary']}" for item in sealed["places"][place]["findings"]))


_KINDS = {"free_reading": (READING_SCHEMA, _READING_QUESTION), "checklist": (ANSWERS_SCHEMA, _CHECKLIST_QUESTION)}


def card_guidance(repository_root: Path, kind: str) -> tuple[str, Any, str]:
    """The response schema, the guidance bundle and its text for a call of this kind."""
    schema, question = _KINDS[kind]
    bundle = compose(repository_root, role=ROLE, persona=None, response_schema=schema, review_flow=ReviewFlow.DIRECT, task={
        "task_id": f"check-cards-{kind}", "question": question, "proof_obligations": [schema],
        "prohibited_claims": ["compliance certification", "absence inferred from missing evidence"]})
    return schema, bundle, render_prompt(bundle)


def readings_in_one_call(profile: Mapping[str, Any]) -> int:
    return max(1, int(int(profile["max_output_tokens"]) * 0.75) // READING_TOKENS)


class _Calls:
    """The extra calls of the cards: one guidance bundle for each kind, a receipt for each call."""

    def __init__(self, *, repository_root: Path, run_root: Path, infer: Infer, profile: Mapping[str, Any],
                 correlation: Mapping[str, str]) -> None:
        self.run_root, self.infer, self.profile, self.correlation = run_root, infer, profile, dict(correlation)
        self.log, self.guidance = PipelineLog(run_root), {}
        for kind in _KINDS:
            schema, bundle, text = card_guidance(repository_root, kind)
            self.guidance[kind] = schema, pin_bundle(run_root, bundle), text

    def request(self, kind: str, name: str, task: Mapping[str, Any], retry: int = 0) -> ReviewModelRequest:
        schema, pin, text = self.guidance[kind]
        profile = self.profile
        return ReviewModelRequest(
            schema, ROLE, "general", "owasp", pin["bundle_sha256"], text, dict(task), (), str(profile["provider"]),
            str(profile["model"]), str(profile["reasoning"]), int(profile["max_input_tokens"]),
            int(profile["max_output_tokens"]), cell_id=f"owasp:cards:{kind}:{name}:{retry}")

    def ask(self, kind: str, name: str, task: Mapping[str, Any]) -> tuple[Any, str, list[dict[str, Any]]]:
        """The reply, the state of the call and its attempts. A refused or cut-off request is not sent again."""
        attempts: list[dict[str, Any]] = []
        try:
            reply, state = self._ask(kind, name, task, attempts)
        except Exception as error:
            if not containable_failure(error):
                raise
            reply, state = None, "failed"
            self.log.write("OWASP_CARD_CALL_FAILED", **self.correlation, details={
                "kind": kind, "name": name, "error_class": type(error).__name__, "error": error_text(error)})
        return reply, state, attempts

    def _ask(self, kind: str, name: str, task: Mapping[str, Any], attempts: list[dict[str, Any]]) -> tuple[Any, str]:
        profile, schema = self.profile, self.guidance[kind][0]
        tries, timeout = 1 + int(profile["retries"]), int(profile["timeout_seconds"])
        engine = Execution(timeout_seconds=timeout * tries, max_calls=tries,
                           context=CallContext(self.run_root, **self.correlation, batch_id=f"cards-{name}"))
        answers = recorded(self.infer, cell=f"owasp:cards:{kind}", conversation=f"owasp:cards:{kind}:{name}")
        state, retry_reason = "failed", None
        for retry in range(tries):
            sent = self.request(kind, name, task, retry)
            attempt: dict[str, Any] = {
                "role": ROLE, "kind": kind, "guidance": self.guidance[kind][1]["bundle_sha256"], "name": name,
                "dispatched": False, "outcome": "failed", "requested_provider": sent.provider,
                "requested_model": sent.model, "served_provider": None, "served_model": None,
                "input_tokens_reported": None, "output_tokens_reported": None, "cache_tokens_reported": None,
                "retry": retry, "estimated_input_tokens": estimate_tokens(sent)}
            started, before, reply = time.monotonic(), len(engine.receipts), None
            try:
                reply = engine.call(answers, sent, timeout_seconds=timeout, retry_count=retry,
                                    retry_reason=retry_reason).proposal
                if is_json_embedded_cyber_refusal(reply):
                    state = "refused"
                elif not isinstance(reply, Mapping) or reply.get("schema") != schema:
                    raise ModelOutputError("the reply has another schema", failure_class="schema_mismatch")
                else:
                    state = attempt["outcome"] = "complete"
            except (ModelOutputError, CopilotRoutingError, ProviderError, TimeoutError, subprocess.TimeoutExpired,
                    ExecutionLimit) as error:
                if isinstance(error, CopilotRoutingError) and (safety.active() or error.__cause__ is not None):
                    raise
                if not isinstance(error, CopilotRoutingError) and is_system_fault(error):
                    raise
                kind_of = getattr(error, "failure_class", None)
                state = ("refused" if kind_of == "refusal" or is_cyber_refusal_exception(error)
                         else "truncated" if kind_of == "truncated_output"
                         else "budget" if isinstance(error, ExecutionLimit) else "failed")
                retry_reason = failure_category(error).value
                attempt.update(error_class=type(error).__name__, error=error_text(error))
            finally:
                if len(engine.receipts) > before:
                    call = engine.receipts[-1]
                    attempt.update({
                        "served_provider": call.served_provider, "served_model": call.served_model,
                        "usage_source": call.usage.source, "usage_unavailable_reason": call.usage.unavailable_reason,
                        "dispatched": call.dispatched,
                        **{key + "_reported": value for key, value in call.usage.actual.items()}})
                attempt.update(state=state, duration_ms=max(0, int((time.monotonic() - started) * 1000)))
                attempts.append(attempt)
                self.log.write("OWASP_CARD_ATTEMPT", **self.correlation,
                               details={key: value for key, value in attempt.items() if key != "error"})
            if state != "failed":
                return (reply if state == "complete" else None), state
        return None, state

    def seal(self, kind: str, name: str, value: Mapping[str, Any]) -> str:
        from .assessment import _publish_receipt

        payload = canonical_json({"schema": RECEIPT_SCHEMA, "kind": kind, "name": name, **value})
        key = digest([RECEIPT_SCHEMA, kind, name, self.correlation["attempt_id"]])
        path = self.run_root / "data/indexes/owasp/receipts" / self.correlation["attempt_id"] / f"{key}.json"
        return _publish_receipt(self.run_root, path, payload, key=key).relative_to(self.run_root).as_posix()


def _reading_rows(reply: Mapping[str, Any], names: Mapping[str, Location]) -> dict[str, list[dict[str, Any]]]:
    """The places with exactly one usable row. A place without one was not read, whatever else came back."""
    rows: dict[str, list[Any]] = defaultdict(list)
    for row in reply.get("places") if isinstance(reply.get("places"), list) else ():
        if isinstance(row, Mapping) and row.get("place") in names:
            rows[row["place"]].append(row.get("findings"))
    found = {}
    for name, given in rows.items():
        place = names[name]
        if len(given) != 1 or not isinstance(given[0], list):
            continue
        kept = []
        for item in given[0]:
            lines, text = (item.get("lines"), item.get("summary")) if isinstance(item, Mapping) else (None, None)
            if not isinstance(text, str) or not text.strip():
                continue
            good = (isinstance(lines, list) and len(lines) == 2 and all(type(line) is int for line in lines)
                    and place.lines[0] <= lines[0] <= lines[1] <= place.lines[1])
            # Lines that do not resolve make the finding one about the whole place; it is not dropped.
            kept.append({"summary": redact(text.strip())[0][:MAX_TEXT_CHARS],
                         "lines": list(lines) if good else list(place.lines), "lines_resolved": good})
        found[place.id] = kept
    return found


def ask_cards(todo: Plan, *, repository_root: Path, run_root: Path, resolver: EvidenceResolver, infer: Infer,
              profile: Mapping[str, Any], correlation: Mapping[str, str],
              run: Run = lambda work, items: [work(item) for item in items]) -> CardAnswers:
    """Read, seal, ask and settle. ``run`` maps the calls over their inputs, in parallel if the caller wants."""
    library, selection, owners = todo.library, todo.once.selection, todo.once.owners
    calls = _Calls(repository_root=repository_root, run_root=run_root, infer=infer, profile=profile,
                   correlation=correlation)
    limit = int(profile["max_input_tokens"])
    answers = [answer for found in todo.settled.values() for answer in found.values()]
    answers += settle_tools(library, todo.selection, {})
    attempts: list[dict[str, Any]] = []
    receipts: dict[str, None] = {}
    sources: dict[str, dict[str, Any]] = {}
    read: dict[str, tuple[FirstReading, tuple[str, ...]]] = {}
    unread: list[Location] = []
    locations = {place.id: place for place in selection.locations}

    def for_every_owner(given: Iterable[Answer]) -> None:
        """An answer about the source is one for each component that owns it and asks the item."""
        answers.extend(replace(answer, subject=owner) for answer in given for owner in owners[answer.subject]
                       if answer.item in todo.to_ask(owner))

    def open_items(place: str, reason: str, detail: str = "") -> None:
        for_every_owner(Answer(library.sha256, place, item, "not_checked", "inference", reason, detail,
                               source_sha256=locations[place].source_sha256) for item in selection.asked(place))

    def same_source(places: Iterable[str]) -> dict[str, Any]:
        others = {place: [name for name in owners[place] if name != place] for place in places}
        others = {place: names for place, names in others.items() if names}
        return {"same_source": others} if others else {}

    for place in selection.locations:
        entry = todo.found.places[place.id]
        try:
            record = resolver.materialize(entry.identity, component_id=place.component, locator=entry.locator)
        except Exception as error:
            if not containable_failure(error):
                raise
            open_items(place.id, "failure", f"the source could not be read: {error_text(error)}")
            continue
        last = place.lines[0] + record["excerpt"].count("\n")
        sources[place.id] = {"path": place.path, "lines": [place.lines[0], min(last, place.lines[1])],
                             "function": entry.function, "source": _numbered(record["excerpt"], place.lines[0])}
        known = assessor_reading(run_root, place.id, questions_at(todo, place.id))
        if known:
            read[place.id] = known
        else:
            unread.append(place)

    def reading_task(places: Sequence[Location]) -> dict[str, Any]:
        return {"mode": "free_reading", "contract": _READING_CONTRACT, "places": [
            {"place": f"P{number}", **sources[place.id]} for number, place in enumerate(places, 1)]}

    most = readings_in_one_call(profile)
    groups, start = [], 0
    while start < len(unread):
        end = min(len(unread), start + most)
        while end - start > 1 and estimate_tokens(
                calls.request("free_reading", "size", reading_task(unread[start:end]))) > limit:
            end = start + (end - start) // 2
        group, start = unread[start:end], end
        if len(group) == 1 and estimate_tokens(calls.request("free_reading", "size", reading_task(group))) > limit:
            open_items(group[0].id, "limit", f"max_input_tokens={limit}")
        else:
            groups.append(group)

    def read_freely(places: Sequence[Location]) -> tuple[Sequence[Location], str, str | None, set[str], list[dict]]:
        name = digest([place.id for place in places])[:16]
        reply, state, made = calls.ask("free_reading", name, reading_task(places))
        rows = _reading_rows(reply or {}, {f"P{number}": place for number, place in enumerate(places, 1)})
        sealed = calls.seal("free_reading", name, {
            "state": state, "model": str(profile["model"]),
            "places": {place: {**sources[place], "source_sha256": locations[place].source_sha256, "findings": found}
                       for place, found in rows.items()}, **same_source(rows)})
        return places, state, sealed, set(rows), made

    for places, state, sealed, done, made in run(read_freely, groups):
        attempts += made
        receipts[sealed] = None
        for place in places:
            if place.id in done:
                read[place.id] = free_reading(run_root, sealed, place.id), (sealed,)
            else:
                open_items(place.id, {"refused": "refusal", "failed": "failure", "complete": "no_answer"}.get(state, state),
                           "no free reading, so no checklist was sent")

    evidence = {place: PlaceEvidence(
        reading, (Shown(sources[place]["path"], tuple(sources[place]["lines"])),), estimate_tokens(sources[place]))
        for place, (reading, _) in read.items()}
    # The guidance and the frame of the task share the input limit with the checklist.
    frame = estimate_tokens(calls.request("checklist", "size", {"mode": "checklist", "checklist": "", "places": []}))
    questions, unasked = build_questions(library, selection, evidence, BatchLimits(
        max_output_tokens=int(profile["max_output_tokens"]), max_input_tokens=max(1, limit - frame)))
    for_every_owner(unasked)

    def put(question: Question) -> tuple[Question, Any, str, str, list[dict[str, Any]]]:
        places = {name: part.location.id for name, part in question.parts.items()}
        name = digest([question.release, question.text, list(places.values())])[:16]
        reply, state, made = calls.ask("checklist", name, {
            "mode": "checklist", "checklist": question.text,
            "places": [{"place": name, **sources[place], "you_recorded": list(read[place][0].findings)}
                       for name, place in places.items()]})
        sealed = calls.seal("checklist", name, {
            "state": state, "model": str(profile["model"]), "question_sha256": hashlib.sha256(
                question.text.encode()).hexdigest(), "card_release_sha256": question.release, "places": places,
            "readings": {place: {"sha256": read[place][0].sha256, "receipts": list(read[place][1])}
                         for place in places.values()}, **same_source(places.values()), "reply": reply})
        return question, reply, state, sealed, made

    missing: list[str] = []
    notes: list[dict[str, Any]] = []
    unmatched = 0
    for question, reply, state, sealed, made in run(put, questions):
        attempts += made
        receipts[sealed] = None
        done = settle(question, reply, state)
        for_every_owner(done.answers)
        missing += done.anything_else_missing
        unmatched += len(done.unmatched)
        for place, concerns in done.anything_else.items():
            for concern in concerns:
                cited = next((row for row in concern.get("citations") or () if isinstance(row, Mapping)), {})
                lines = cited.get("lines")
                good = (isinstance(lines, list) and len(lines) == 2 and all(type(line) is int for line in lines)
                        and locations[place].lines[0] <= lines[0] <= lines[1] <= locations[place].lines[1])
                notes.append({"place": place, "from": "checklist", "receipt": sealed, "lines": list(
                    lines if good else locations[place].lines), "summary": redact(
                        str(concern.get("summary") or ""))[0][:MAX_TEXT_CHARS]})
    for place, (_, sealed) in read.items():
        for receipt in sealed:
            if receipt in receipts:
                notes += [{"place": place, "from": "free_reading", "receipt": receipt, "lines": item["lines"],
                           "summary": item["summary"]} for item in json.loads(
                               (run_root / receipt).read_text(encoding="utf-8"))["places"][place]["findings"]]
    notes.sort(key=lambda item: (item["place"], item["from"], item["lines"], item["summary"]))
    component_of = {place.id: place.component for place in todo.selection.locations}
    findings = tuple(Finding(f"card-note-{digest({**note, 'place': owner})[:16]}", "owasp_check_cards",
                             component=component_of[owner], path=locations[note["place"]].path,
                             lines=tuple(note["lines"]), saw_cards=note["from"] == "checklist")
                     for note in notes for owner in owners[note["place"]])
    notes = [{**note, "components": sorted({component_of[owner] for owner in owners[note["place"]]})} for note in notes]
    shown_now = {owner: given.shown for place, given in evidence.items() for owner in owners[place]}
    shown = {place: (*todo.shown.get(place, ()), *shown_now.get(place, ())) for place in {*todo.shown, *shown_now}}
    result = CardAnswers(
        tuple(answers), shown, findings, tuple(notes), tuple(sorted(set(missing))), unmatched, tuple(attempts),
        tuple(receipts), {"free_readings": len(groups), "checklists": len(questions),
                          "places_read_by_the_assessor": len(evidence) - sum(
                              1 for _, sealed in read.values() if sealed[0] in receipts),
                          "places_read_freely": sum(1 for _, sealed in read.values() if sealed[0] in receipts)})
    check_read_first(run_root, result.receipts)
    return result


def questions_at(todo: Plan, place: str) -> list[Asked]:
    """The control questions that cover a piece of source, of every component that owns it."""
    return [asked for owner in todo.once.owners[place] for asked in todo.questions.get(owner, ())]


def check_read_first(run_root: Path, receipts: Iterable[str]) -> None:
    """Every place of a sealed checklist was read first: its reading is made again from the receipts it names."""
    for name in receipts:
        sealed = json.loads((run_root / name).read_text(encoding="utf-8"))
        if sealed["kind"] != "checklist":
            continue
        for place, reading in sealed["readings"].items():
            if not reading["receipts"]:
                raise ValueError(f"{name}: no sealed first reading of {place}")
            kinds = {json.loads((run_root / item).read_text(encoding="utf-8")).get("kind") for item in reading["receipts"]}
            if kinds == {"free_reading"} and free_reading(
                    run_root, reading["receipts"][0], place).sha256 != reading["sha256"]:
                raise ValueError(f"{name}: the first reading of {place} is not the sealed one")
            if "checklist" in kinds:
                raise ValueError(f"{name}: the first reading of {place} had seen a checklist")
