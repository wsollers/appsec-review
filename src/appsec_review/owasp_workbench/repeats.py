"""Ask a question once when several components hold the same source, and record its answer for each of them.

A file that several components build is packaged for each of them, so the same function meets the same control more
than once. Two questions are the same only when everything the answer rests on is: the reviewed procedure, the
function, its evidence, the linked callers and callees, and the roles of the component. Routing and graph context name
the component itself and are never evidence, so they do not count. Any other difference is a separate question.

The wider rule also ignores the roles, and the question that is asked may show more linked source than its copy, never
less. A component that is only for tests asks only if no other one does. The question sets always use it. For the other
questions a setting decides, because it changes requests that an earlier attempt may have paid for.
"""
from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from copy import deepcopy
from dataclasses import dataclass
from typing import Any

from . import earlier_failures, failure_check
from .assessment import (
    CONTROL_UNRESOLVED, NOT_SELECTED_FOR_REVIEW, REVIEW_NOT_DISPATCHED, SOME_DEPEND_ON_SWITCH,
    SOME_NOT_APPLICABLE, SOME_WITHOUT_FAILURE,
    TURN_SCHEMA, _merge_status, run_batch,
)
from .batching import _slice_package_obligations
from .standards import digest

_BOUND = frozenset({"component_id", "evidence_id", "evidence_ids", "primary_evidence_id", "primary_evidence_ids",
                    "obligation_id", "subject_id", "omitted_subject_ids"})
_NOT_ASKED = {"status": "not_dispatched", "proposal": None, "attempts": []}


def _unbound(value: Any) -> Any:
    """``value`` without the identities that only say which component or package it belongs to."""
    if isinstance(value, Mapping):
        return {key: _unbound(item) for key, item in value.items() if key not in _BOUND}
    if isinstance(value, (list, tuple)):
        return [_unbound(item) for item in value]
    return value


def _same(values: Iterable[Any]) -> list[str]:
    return sorted(digest(_unbound(value)) for value in values)


def _asked_about(package: Mapping[str, Any], item: Mapping[str, Any]) -> str:
    """What the question asks; cheap, so that only questions that share it are compared in full."""
    return digest([package.get("standard"), package.get("version"), package.get("profile"), package["control"],
                   _unbound(item)])


@dataclass(frozen=True, slots=True)
class _Rests:
    """What an answer rests on: the function itself, what is shown with it, and what is said to be unknown."""

    own: tuple[str, ...]
    shown: frozenset[str]
    unknown: frozenset[str]
    context: tuple[str, ...]

    def covers(self, other: _Rests) -> bool:
        """Whether nothing that the other question shows is missing here; only more source may answer what it calls unknown."""
        return (self.own == other.own and self.context == other.context and self.shown >= other.shown
                and (self.unknown == other.unknown or self.shown > other.shown and self.unknown < other.unknown))


def _rests_on(package: Mapping[str, Any], item: Mapping[str, Any]) -> _Rests:
    """The source sent with the question: its own, and the callers and callees linked to it."""
    sent = _slice_package_obligations(package, [item])
    own = {record["evidence_id"]: digest(_unbound(record)) for record in sent["evidence_references"]}
    context = sent.get("call_context") or {}
    links = {digest([own.get(link["primary_evidence_id"]), own.get(link["evidence_id"]), _unbound(link)])
             for link in context.get("links", ())}
    return _Rests(tuple(sorted(own[identity] for identity in item["evidence_ids"] if identity in own)),
                  frozenset({*own.values(), *links}), frozenset(_same(context.get("unknown", ()))),
                  tuple(_same(context.get("context") or ())))


def _roles(package: Mapping[str, Any]) -> list[str]:
    return sorted(package["component"].get("roles") or ())


_FACES_NETWORK = frozenset({"network", "application_api_server"})


def _only_tests(package: Mapping[str, Any]) -> bool:
    return "test_development_only" in _roles(package)


def ask_once(packages_by_batch: Mapping[str, Sequence[dict[str, Any]]], *, wider: bool = True) -> int:
    """Mark every question that another component already asks; return how many were marked.

    The component that is shown the most asks it, then one that faces a network, then the one that may read the most
    files. A marked question names the one that is asked, and how the roles of the two differ. The network counts only
    between components with different roles, so it never changes who asks under the stricter rule.
    """
    questions: dict[str, list[tuple[dict[str, Any], int]]] = {}
    for packages in packages_by_batch.values():
        for package in packages:
            for position, item in enumerate(package["proof_obligations"]):
                if item.get("supported"):
                    questions.setdefault(_asked_about(package, item), []).append((package, position))
    marked = 0
    for candidates in questions.values():
        if len({package["component"]["component_id"] for package, _ in candidates}) < 2:
            continue
        order = sorted(
            ((_rests_on(package, package["proof_obligations"][position]), package, position)
             for package, position in candidates),
            key=lambda value: (_only_tests(value[1]), -len(value[0].shown),
                               _FACES_NETWORK.isdisjoint(_roles(value[1])), -len(value[1].get("expansion_identities", ())),
                               str(value[1]["component"]["component_id"]), value[1]["row_id"], value[2]))
        askers: list[tuple[_Rests, dict[str, Any], int]] = []
        for rests, package, copy in order:
            own_component = package["component"]["component_id"]
            asker, position = next(((other, at) for held, other, at in askers
                                    if other["component"]["component_id"] != own_component
                                    and (held.covers(rests) if wider or package.get("question_set") else
                                         held == rests and _roles(other) == _roles(package))),
                                   (None, 0))
            if asker is None:
                askers.append((rests, package, copy))
                continue
            component = asker["component"]["component_id"]
            items = list(package["proof_obligations"])
            items[copy] = {
                **items[copy], "supported": False,
                "reason": f"asked once, for component {component}, which holds the same source; "
                          "no answer to that question was accepted",
                "not_asked": {"why": "repeat", "row_id": asker["row_id"], "component_id": component,
                              "obligation_id": asker["proof_obligations"][position]["obligation_id"],
                              **({"asked_roles": _roles(asker), "own_roles": _roles(package)}
                                 if _roles(asker) != _roles(package) else {})}}
            package["proof_obligations"] = items
            marked += 1
    return marked


def is_repeat(item: Mapping[str, Any]) -> bool:
    return (item.get("not_asked") or {}).get("why") == "repeat"


def _answers(batch_results: Iterable[Mapping[str, Any]], role: str) -> dict[tuple[str, str], dict[str, Any]]:
    found = {}
    for batch in batch_results:
        outcome = batch.get(role) or {}
        for row in (outcome.get("proposal") or {}).get("results", ()):
            models = outcome.get("answered_by", {}).get(row["row_id"], {})
            for item in row["obligations"]:
                found[row["row_id"], item["obligation_id"]] = {
                    "item": item, "models": models.get(item["obligation_id"])}
    return found


def _bound_to(package: Mapping[str, Any], question: Mapping[str, Any], answer: Mapping[str, Any],
              resolver: Any) -> dict[str, Any]:
    """The answer with its citations read again for this component; one it cannot read is left to be rejected."""
    item = {**deepcopy(dict(answer)), "obligation_id": question["obligation_id"], "subject_id": question["subject_id"]}
    for relation in ("supporting", "contradictory"):
        references = []
        for reference in item[relation]:
            try:
                references.append(resolver.materialize(
                    reference["source_identity"], component_id=package["component"]["component_id"],
                    locator=reference["locator"])["reference"])
            except ValueError:
                references.append(reference)
        item[relation] = references
    return item


def _row_only_gaps(row: Mapping[str, Any]) -> set[str]:
    """What went wrong with a row as a whole; the rest of its gaps follow from its answers and are decided again."""
    decided = {gap for item in row.get("obligations", ())
               for gap in (*item.get("gaps", ()), *(item.get("independent_assessment") or {}).get("gaps", ()))}
    return {gap for gap in row.get("gaps", ()) if gap not in decided
            and gap not in {CONTROL_UNRESOLVED, REVIEW_NOT_DISPATCHED}
            and not any(text in gap for text in (
                NOT_SELECTED_FOR_REVIEW, SOME_DEPEND_ON_SWITCH, SOME_NOT_APPLICABLE, SOME_WITHOUT_FAILURE))}


def record_repeats(packages_by_batch: Mapping[str, Sequence[Mapping[str, Any]]],
                   batch_results: Sequence[Mapping[str, Any]], results: Sequence[Mapping[str, Any]], *,
                   resolver: Any, **run: Any) -> list[dict[str, Any]]:
    """``results`` with every accepted answer also recorded for the components whose question was not asked again.

    The rows are decided by the same rules as any other, over the answers they own and the ones they share.
    """
    written, checked, rechecked = (_answers(batch_results, role)
                                   for role in ("worker", "independent_review", failure_check.NAME))
    asked_roles = [("worker", written), ("independent_review", checked)]
    if run.get("failure_profile") is not None:
        asked_roles.append((failure_check.NAME, rechecked))
    batches = {batch["batch_id"]: batch for batch in batch_results}
    rows = {row["row_id"]: dict(row) for row in results}
    # The state of the rows before anything is shared: an answer is only ever taken from the row that asked.
    original = {row["row_id"]: row for row in results}
    left_out = {(row["row_id"], (item.get("obligation") or item).get("obligation_id")) for row in results
                for item in row.get("obligations", ()) if NOT_SELECTED_FOR_REVIEW in
                (item.get("independent_assessment") or {}).get("gaps", ())}
    for batch_id, packages in packages_by_batch.items():
        for package in packages:
            shared = {item["obligation_id"]: (item["not_asked"]["row_id"], item["not_asked"]["obligation_id"])
                      for item in package["proof_obligations"] if is_repeat(item)}
            missing = [original[key[0]] for key in dict.fromkeys(shared.values())
                       if key not in written and key[0] in original]
            # A failure of an earlier attempt is checked even where the assessor gave no answer.
            findings = package.get(earlier_failures.FINDINGS, ())
            shared = {identity: key for identity, key in shared.items()
                      if key in written or identity in findings and key in checked}
            if package["row_id"] not in original:
                continue
            row_id, before = package["row_id"], original[package["row_id"]]
            unanswered = {gap for row in missing for gap in _row_only_gaps(row) if not gap.startswith("reviewer: ")}
            if not shared:
                if unanswered:
                    rows[row_id]["gaps"] = sorted({*before.get("gaps", ()), *unanswered})
                continue
            why = {identity: {"reason": answer["gaps"][0]} for identity, key in shared.items() if key not in written
                   for answer in original[key[0]]["obligations"]
                   if answer["obligation"]["obligation_id"] == key[1] and answer["gaps"]}
            questions = [{**{key: value for key, value in item.items() if key not in {"not_asked", "reason"}},
                          "supported": True, **why.get(item["obligation_id"], {})} if item["obligation_id"] in shared else item
                         for item in package["proof_obligations"]]
            full = {**package, "proof_obligations": questions}
            asks = any(item.get("supported") for item in package["proof_obligations"])
            sources = {item["obligation_id"]: shared.get(item["obligation_id"], (row_id, item["obligation_id"]))
                       for item in questions if item.get("supported")}
            outcomes = {}
            for role, answers in asked_roles:
                held = {identity: answers[key] for identity, key in sources.items() if key in answers}
                own = (batches.get(batch_id) or {}).get(role) or _NOT_ASKED
                states = [{"status": "reused"}] if any(identity in shared for identity in held) else []
                if asks:
                    states.append({"status": own.get("row_status", {}).get(row_id, own["status"])})
                if role != "worker":
                    states = [state for state in states if state["status"] != "not_dispatched"]
                else:
                    # A question that its own row never got answered leaves this row just as incomplete.
                    states.extend({"status": row["execution_completion"]} for row in missing)
                outcomes[role] = {
                    "status": _merge_status(states), "row_status": {row_id: _merge_status(states)}, "attempts": [],
                    "review_flow": run["settings"].review_flow.value,
                    "answered_by": {row_id: {identity: value["models"] for identity, value in held.items()
                                             if value["models"]}},
                    "proposal": {"schema": TURN_SCHEMA, "action": "final", "results": [{
                        "row_id": row_id, "obligations": [
                            _bound_to(package, item, held[item["obligation_id"]]["item"], resolver)
                            for item in questions if item["obligation_id"] in held]}]},
                } if states else dict(_NOT_ASKED)
                if own.get("first_pass"):
                    outcomes[role]["first_pass"] = own["first_pass"]
            decided, = run_batch(
                **run, batch={"batch_id": batch_id, "fingerprint": ""}, packages=[full], resolver=resolver,
                infer=_never, worker_result=outcomes["worker"],
                failure_result=outcomes.get(failure_check.NAME), review_result=(
                    outcomes["independent_review"],
                    {row_id: {identity for identity, key in sources.items() if key in left_out}}))["results"]
            told = unanswered | (_row_only_gaps(before) if asks else set())
            for key in set(shared.values()) - checked.keys() - left_out:
                told |= {gap for gap in _row_only_gaps(original.get(key[0]) or {}) if gap.startswith("reviewer: ")}
            rows[row_id] = {
                **decided, "gaps": sorted({*decided["gaps"], *told}),
                # A row whose batch was never launched carries no counts.
                **{key: before.get(key, 0) for key in ("worker_attempt_count", "reviewer_attempt_count")},
                "shared_answer_count": len(shared),
                "shared_answers": [{"obligation_id": identity, "asked_row_id": key[0], "asked_obligation_id": key[1]}
                                   for identity, key in sorted(shared.items())],
                "limitations": sorted({*decided["limitations"], *_other_roles(package, shared),
                                       f"{len(shared)} answer(s) are those given for another component that holds "
                                       "the same source; they were not asked again"})}
    return [rows[row["row_id"]] for row in results]


def _other_roles(package: Mapping[str, Any], shared: Mapping[str, Any]) -> set[str]:
    """How the components that were asked differ from this one in what they do."""
    marks = [item["not_asked"] for item in package["proof_obligations"] if item["obligation_id"] in shared]
    return {f"component {mark['component_id']}, for which it was asked, has the roles {', '.join(mark['asked_roles']) or 'none'}; "
            f"this one has {', '.join(mark['own_roles']) or 'none'}" for mark in marks if "asked_roles" in mark}


def _never(*_: Any, **__: Any) -> Any:
    raise AssertionError("recording a shared answer never calls a model")
