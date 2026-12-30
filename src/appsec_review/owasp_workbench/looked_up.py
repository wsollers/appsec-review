"""Source the assessor looked up, given to the reviewer as plain evidence.

The reviewer gets the source and nothing else of the assessor: not what it answered, why, or what it asked for
and did not get. Which source fits is decided by the order of the lookups, never by what the assessor cited.
"""
from __future__ import annotations

from typing import Any, Iterable, Mapping, Sequence

from appsec_review.machine_faults import raise_machine_fault
from appsec_review.storage import canonical_json

from . import side_context
from .batching import SLICED_WITH
from .call_context import with_context
from .evidence import EvidenceResolver
from .gap_counts import asked_places, with_condensed_gaps
from .read_budget import entry_bytes, tokens_of

SHARE_OF_INPUT = 4  # The looked-up source of one review takes at most a quarter of the input limit.
DID_NOT_FIT = "source looked up for these questions did not fit in this review and is not in it"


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
                   wire: bool) -> list[Mapping[str, Any]]:
    """The review's packages with the looked-up source of their own questions, as far as its share allows.

    A package says in its limitations how much was left out for lack of room.
    """
    room = max_input_tokens // SHARE_OF_INPUT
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
                  and _questions(package, lookup) and not _holds(package, lookup)]
        if not wanted:
            continue
        try:
            record = resolver.materialize(lookup["source_identity"], component_id=lookup["component_id"],
                                          locator=lookup["locator"], max_lines=max_lines)
        except (ValueError, OSError, UnicodeError) as exc:
            raise_machine_fault(exc)
            continue  # The reviewer can still ask for it; a source that cannot be read is no evidence.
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


def _holds(package: Mapping[str, Any], lookup: Mapping[str, Any]) -> bool:
    """Whether the package already has these lines, in whole and readable."""
    wanted = lookup["locator"]
    for record in package["evidence_references"]:
        held = record["reference"]["locator"]
        if held == wanted:
            return True
        if (wanted.get("lines") and held.get("lines") and record.get("excerpt")
                and not any("excerpt character cap" in str(gap) for gap in record.get("limitations", ()))
                and (held.get("path"), held.get("file_sha256")) == (wanted.get("path"), wanted.get("file_sha256"))
                and held["lines"][0] <= wanted["lines"][0] and wanted["lines"][1] <= held["lines"][1]):
            return True
    return False
