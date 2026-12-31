"""Source the assessor looked up, given to the reviewer as plain evidence.

The reviewer gets the source and nothing else of the assessor: not what it answered, why, or what it asked for
and did not get. Which source fits is decided by the order of the lookups, never by what the assessor cited. Every
question has its own room, so that the size of its batch doesn't decide what its reviewer sees. Without the setting
`whole_source_lookups` the questions share one room, as in the runs before it: their paid reviews can be used again.
"""
from __future__ import annotations

from typing import Any, Iterable, Mapping, Sequence

from appsec_review.storage import canonical_json

from . import side_context
from .batching import OWN_ROOM, SLICED_WITH
from .call_context import with_context
from .evidence import EvidenceResolver
from .gap_counts import asked_places, with_condensed_gaps
from .read_budget import entry_bytes, tokens_of

SHARE_OF_INPUT = 3  # The looked-up source of one question takes at most a third of the input limit.
SHARED_PART_OF_INPUT = 4  # Without a room of its own for each question, that of a whole review takes at most a quarter.
DID_NOT_FIT = "source looked up for these questions did not fit in this review and is not in it"
_NAMED_QUESTIONS = 4


def lookups_of(answers: Iterable[Mapping[str, Any]], packages: Sequence[Mapping[str, Any]],
               component_of: Mapping[str, str]) -> list[dict[str, Any]]:
    """Where each given piece of source is, and the questions of the request it was given to."""
    questions = sorted({item["obligation_id"] for package in packages for item in package["proof_obligations"]
                        if item.get("supported")})
    return [{"component_id": component_of[ref["source_identity"]], "source_identity": ref["source_identity"],
             "locator": ref["locator"], "obligation_ids": questions}
            for answer in answers if (ref := answer.get("reference"))]


def definitions_of(entries: Iterable[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """The code that was given beside the evidence, for the questions it was given to."""
    return [{"component_id": entry["component_id"], "obligation_ids": entry["obligation_ids"],
             "context": {key: value for key, value in entry.items()
                         if key not in {"component_id", "obligation_ids", "asked"}}} for entry in entries]


def with_looked_up(packages: Sequence[Mapping[str, Any]], lookups: Sequence[Mapping[str, Any]], *,
                   resolver: EvidenceResolver, max_lines: int, max_input_tokens: int,
                   wire: bool, own_room: bool = True) -> list[Mapping[str, Any]]:
    """The review's packages with the looked-up source of their own questions, as far as the share of each allows.

    A package names in its limitations what was left out for lack of room, and for which questions.
    """
    if not own_room:
        return _with_shared_room(packages, lookups, resolver=resolver, max_lines=max_lines,
                                 max_input_tokens=max_input_tokens, wire=wire)
    share = max_input_tokens // SHARE_OF_INPUT
    chosen = [dict(package) for package in packages]
    asked = asked_places(packages)
    spent: dict[tuple[str, str], int] = {}
    paid: set[tuple[str, str, str]] = set()
    left_out: dict[str, dict[str, list[str]]] = {}

    def with_room(package: Mapping[str, Any], questions: Sequence[str], size: int, evidence_id: str = "",
                  ) -> list[str]:
        """The questions that this fits for, charged with it; one that has the evidence already pays nothing."""
        fits = []
        for question in questions:
            key = (package["row_id"], question)
            if (*key, evidence_id) in paid:
                fits.append(question)
            elif spent.get(key, 0) + size <= share:
                spent[key] = spent.get(key, 0) + size
                if evidence_id:
                    paid.add((*key, evidence_id))
                fits.append(question)
        return fits

    def leave_out(package: Mapping[str, Any], lookup: Mapping[str, Any], questions: Iterable[str]) -> None:
        if questions := list(questions):
            named = left_out.setdefault(package["row_id"], {}).setdefault(_place(lookup), [])
            named.extend(question for question in questions if question not in named)

    for lookup in lookups:
        if beside := lookup.get("context"):
            named = side_context.only_named(beside)
            size, name_size = (tokens_of(len(canonical_json(entry))) for entry in (beside, named))
            for number, package in enumerate(chosen):
                if package["component"]["component_id"] != lookup["component_id"]:
                    continue
                questions = _questions(package, lookup)
                fits = with_room(package, questions, size)
                rest = [question for question in questions if question not in fits]
                leave_out(package, lookup, rest)
                whole = _primaries(package, fits)
                only_name = _primaries(package, with_room(package, rest, name_size)) - whole
                if entries := [*side_context.of_questions([beside], whole),
                               *side_context.of_questions([named], only_name)]:
                    chosen[number] = with_context(package, entries)
            continue
        record: dict[str, Any] | None = None
        for package in chosen:
            if package["component"]["component_id"] != lookup["component_id"] or not (
                    questions := _questions(package, lookup)):
                continue
            if held := _held(package, lookup):
                # It is there for another question; a split of the package has to keep it with these ones too.
                questions = [question for question in questions
                             if held["evidence_id"] not in _primaries(package, [question])]
            elif record is None:
                try:
                    record = resolver.materialize(lookup["source_identity"], component_id=lookup["component_id"],
                                                  locator=lookup["locator"], max_lines=max_lines)
                except ValueError:
                    continue  # The reviewer can still ask for it; a source that cannot be read is no evidence.
                record = {**with_condensed_gaps(record, asked), "looked_up": True}
            given = held or record
            fits = with_room(package, questions, tokens_of(entry_bytes(given, wire=wire)), given["evidence_id"])
            leave_out(package, lookup, (question for question in questions if question not in fits))
            if not fits:
                continue
            if not held:
                package["evidence_references"] = [*package["evidence_references"], given]
            package[SLICED_WITH] = [*package.get(SLICED_WITH, ()), {
                "evidence_id": given["evidence_id"], "obligation_ids": fits, OWN_ROOM: True}]
    return [{**package, "limitations": [*package.get("limitations", ()), *(
                f"{DID_NOT_FIT}: {place}, for {_subjects(package, questions)}" for place, questions in named.items())]}
            if (named := left_out.get(package["row_id"])) else package for package in chosen]


def _with_shared_room(packages: Sequence[Mapping[str, Any]], lookups: Sequence[Mapping[str, Any]], *,
                      resolver: EvidenceResolver, max_lines: int, max_input_tokens: int,
                      wire: bool) -> list[Mapping[str, Any]]:
    """One room for the whole review. The packages must stay as they were: a changed byte loses the paid answer."""
    room = max_input_tokens // SHARED_PART_OF_INPUT
    chosen = [dict(package) for package in packages]
    asked = asked_places(packages)
    paid: set[str] = set()
    left_out: dict[str, int] = {}

    def leave_out(package: Mapping[str, Any]) -> None:
        left_out[package["row_id"]] = left_out.get(package["row_id"], 0) + 1

    for lookup in lookups:
        if beside := lookup.get("context"):
            if tokens_of(len(canonical_json(beside))) > room:
                beside = side_context.only_named(beside)
            size = tokens_of(len(canonical_json(beside)))
            for number, package in enumerate(chosen):
                if package["component"]["component_id"] != lookup["component_id"] or not _questions(package, lookup):
                    continue
                if size > room:
                    leave_out(package)
                else:
                    room -= size
                    chosen[number] = with_context(package, [beside])
            continue
        wanted = [package for package in chosen
                  if package["component"]["component_id"] == lookup["component_id"]
                  and _questions(package, lookup) and _held(package, lookup) is None]
        if not wanted:
            continue
        try:
            record = resolver.materialize(lookup["source_identity"], component_id=lookup["component_id"],
                                          locator=lookup["locator"], max_lines=max_lines)
        except ValueError:
            continue  # As above.
        record = {**with_condensed_gaps(record, asked), "looked_up": True}
        if record["evidence_id"] not in paid:
            size = tokens_of(entry_bytes(record, wire=wire))
            if size > room:
                for package in wanted:
                    leave_out(package)
                continue
            room -= size
            paid.add(record["evidence_id"])
        for package in wanted:
            package["evidence_references"] = [*package["evidence_references"], record]
            package[SLICED_WITH] = [*package.get(SLICED_WITH, ()), {
                "evidence_id": record["evidence_id"], "obligation_ids": _questions(package, lookup)}]
    return [{**package, "limitations": [*package.get("limitations", ()), f"{DID_NOT_FIT}: {count} piece(s)"]}
            if (count := left_out.get(package["row_id"])) else package for package in chosen]


def with_gaps(review: Mapping[str, Any], packages: Iterable[Mapping[str, Any]]) -> dict[str, Any]:
    """The review with what ``with_looked_up`` had to leave out of its packages, as a gap of their rows."""
    gaps = {row_id: list(items) for row_id, items in review["row_gaps"].items()}
    for package in packages:
        for text in package.get("limitations", ()):
            if str(text).startswith(DID_NOT_FIT) and text not in gaps.setdefault(package["row_id"], []):
                gaps[package["row_id"]].append(text)
    return {**review, "row_gaps": {row_id: items for row_id, items in gaps.items() if items}}


def _questions(package: Mapping[str, Any], lookup: Mapping[str, Any]) -> list[str]:
    own = {item["obligation_id"] for item in package["proof_obligations"] if item.get("supported")}
    return [identity for identity in lookup["obligation_ids"] if identity in own]


def _primaries(package: Mapping[str, Any], questions: Iterable[str]) -> set[str]:
    """The evidence that these questions are about."""
    wanted = set(questions)
    return {identity for item in package["proof_obligations"] if item["obligation_id"] in wanted
            for identity in item.get("evidence_ids", ())}


def _place(lookup: Mapping[str, Any]) -> str:
    if beside := lookup.get("context"):
        return " ".join([beside["kind"].replace("_", " "), *(str(beside[key]) for key in ("name", "path") if beside.get(key))])
    locator = lookup["locator"]
    lines = locator.get("lines")
    return f"{locator.get('path')}" + (f" lines {lines[0]}-{lines[1]}" if lines else "")


def _subjects(package: Mapping[str, Any], questions: Sequence[str]) -> str:
    names = [str((item.get("subject") or {}).get("name") or item["obligation_id"])
             for item in package["proof_obligations"] if item["obligation_id"] in questions]
    more = len(names) - _NAMED_QUESTIONS
    return ", ".join(names[:_NAMED_QUESTIONS]) + (f" and {more} more" if more > 0 else "")


def _held(package: Mapping[str, Any], lookup: Mapping[str, Any]) -> Mapping[str, Any] | None:
    """The package's own record of these lines, if it has them in whole and readable."""
    wanted = lookup["locator"]
    for record in package["evidence_references"]:
        held = record["reference"]["locator"]
        if held == wanted:
            return record
        if (wanted.get("lines") and held.get("lines") and record.get("excerpt")
                and not any("excerpt character cap" in str(gap) for gap in record.get("limitations", ()))
                and (held.get("path"), held.get("file_sha256")) == (wanted.get("path"), wanted.get("file_sha256"))
                and held["lines"][0] <= wanted["lines"][0] and wanted["lines"][1] <= held["lines"][1]):
            return record
    return None
