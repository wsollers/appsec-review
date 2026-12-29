"""What a generated threat model does not cover, grouped and worded for a reader.

Works only on the accepted output of the generation job. Known gap wordings get a plain sentence; any
other wording is shown as reported, with its variable parts masked so that equal causes still group.
"""
from __future__ import annotations

import re
from collections.abc import Iterable, Mapping, Sequence
from typing import Any

from appsec_review.interchange import GapCode
from appsec_review.reporting.detailed_finding_report import sanitize_report_path, sanitize_report_text
from appsec_review.reporting.model import Block, Box, Bullets, Heading, Item, Note, Para
from appsec_review.reporting.tokens import BoxKind

COVERAGE_TITLE = "What this model does not cover"
COVERAGE_ANCHOR = "not-covered"
MAX_REASONS = 5
MAX_EXAMPLES = 3
EXAMPLE_CHARS = 200
REASON_CHARS = 240
MASK = "..."

LIMITS, UNAVAILABLE, UNOWNED, NOT_LOCATED, PARTIAL, OPEN = (
    "limits_reached", "evidence_unavailable", "no_known_owner", "nothing_located", "evidence_partial",
    "open_questions")

# Most important first.
TOPICS: tuple[tuple[str, str, str], ...] = (
    (LIMITS, "Limits reached",
     "A size or count limit stopped the work early, so only part of what was there is in this model."),
    (UNAVAILABLE, "Evidence not available",
     "These inputs were missing, turned off, failed or empty, so the model was built without them."),
    (UNOWNED, "Items that belong to no known program",
     "These were seen but could not be tied to a program, so its diagram and questions may lack them."),
    (NOT_LOCATED, "Nothing located",
     "No program, place in the source code or other anchor was found for these."),
    (PARTIAL, "Evidence only partly complete",
     "These inputs were used, but part of them was missing or had to be left out."),
    (OPEN, "Open questions in the model",
     "The model itself marks these as not established. Someone has to confirm them."),
)

_TOPIC_BY_CODE: Mapping[str, str] = {
    GapCode.TRUNCATED: LIMITS,
    GapCode.LOCATION_UNRESOLVED: NOT_LOCATED,
    GapCode.PRODUCER_REPORTED_GAP: PARTIAL,
}

# (wording, topic or None for the topic of the gap code, plain sentence)
_GAP_WORDINGS: tuple[tuple[re.Pattern[str], str | None, str], ...] = tuple(
    (re.compile(pattern), topic, sentence) for pattern, topic, sentence in (
        (r"^(?P<name>[\w.]+) reached its bound of \d+", LIMITS,
         "The limit on {name} was reached; the rest was left out"),
        (r"^OTM (?:piece|system) diagram\b.*\btruncated\b", LIMITS,
         "Exported diagrams were shortened because they had too many items to draw"),
        (r"\bis disabled in configuration$", UNAVAILABLE, "Inputs turned off in the configuration"),
        (r"\bis not registered\b", UNAVAILABLE, "Inputs that no step of this review produces"),
        (r"\bhas no accepted handoff\b", UNAVAILABLE, "Inputs that were not ready when the model was built"),
        (r"\bwas declared but nothing was published$", UNAVAILABLE,
         "Inputs that were announced but never delivered"),
        (r"\bwas published but 0 records were read\b", UNAVAILABLE, "Inputs that held no records"),
        (r"\bread its inputs and established nothing\b", UNAVAILABLE,
         "Analysis steps that found nothing they could use"),
        (r"\bbelong to no known process\b", UNOWNED, "Calls and data flows that no known program owns"),
        (r"\bknown only by the build that compiled them\b", UNOWNED,
         "Calls and data flows known only through a build that several programs share"),
        (r"\bdo not settle (?:which build|whether it) compiled the code\b", UNOWNED,
         "Calls and data flows for which the build records do not settle which programs have the code"),
        (r"\bin code that every captured build left out\b", UNOWNED,
         "Calls and data flows in code that none of the captured builds compiled"),
        (r"\bwithout a source span; they were not used$", NOT_LOCATED,
         "Records without a place in the source code; they were not used"),
        (r"^none of the \d+ citations of .+ resolved\b", NOT_LOCATED,
         "Items removed because none of their source references could be found"),
        (r"^graph interaction from (?P<name>.+?) was not established\b", PARTIAL,
         "Calls and data flows reported by {name} that lacked a needed fact and were left out"),
        (r"^call language is missing\b", PARTIAL,
         "Calls whose programming language is not recorded; they were left out"),
        (r"\bwas accepted with \d+ upstream gaps\b", PARTIAL, "Inputs that were themselves incomplete"),
    ))

_UNKNOWN_KINDS: Mapping[str, tuple[str, str]] = {
    "flow_endpoint_unresolved": (UNOWNED, "Data flows with an end that is not tied to a known program or store"),
    "deployment_not_described": (UNAVAILABLE, "How the system is deployed is not described"),
    "evidence_request_unserved": (UNAVAILABLE, "Evidence that was asked for but not delivered"),
    "no_element_established": (NOT_LOCATED, "No program could be established from the accepted inputs"),
    "authentication_not_located": (NOT_LOCATED, "Programs for which no check of who the user is was recognised"),
    "datastore_unidentified": (NOT_LOCATED, "Data stores that could not be identified"),
    "citation_unresolved": (NOT_LOCATED, "Source references that could not be found"),
    "runtime_role_unknown": (OPEN, "Programs whose role at run time is not known"),
    "peer_unidentified": (OPEN, "Network peers that could not be identified"),
    "protocol_unknown": (OPEN, "Data flows whose protocol is not known"),
    "boundary_not_established": (OPEN, "Trust boundaries that are not established"),
    "asset_sensitivity_unknown": (OPEN, "Assets whose sensitivity is not known"),
    "uncited_model_inference": (OPEN, "Statements made by a language model without a source reference"),
    "assumption_unverified": (OPEN, "Assumptions that nobody has verified"),
    "role_privilege_ambiguous": (OPEN, "Roles whose privileges are not clear"),
    "piece_assignment_heuristic": (OPEN, "Items placed in a part of the system by a rule of thumb"),
}
UNHELD_ASSETS = "Assets that no known program holds"
EMPTY_PIECES = "Parts of the system in which nothing was located"

_VARIABLE = re.compile(r"`[^`]*`|'[^']*'|\"[^\"]*\"|\S*[/\\]\S*|\b[\w-]+:[0-9a-f]{8,}\b|\b\d+\b")


def _mappings(value: Any) -> list[Mapping[str, Any]]:
    return [item for item in value if isinstance(item, Mapping)] if isinstance(value, (list, tuple)) else []


def _first_text(record: Mapping[str, Any], *keys: str) -> str:
    return next((text for key in keys if isinstance(text := record.get(key), str) and text.strip()), "")


def _classify_gap(gap: Mapping[str, Any]) -> tuple[str, str, str]:
    """``(topic, grouping sentence, example)`` of one gap record."""
    reason = _first_text(gap, "reason", "detail", "scope_id") or "no reason was recorded"
    by_code = _TOPIC_BY_CODE.get(str(gap.get("code") or ""), UNAVAILABLE)
    for pattern, topic, sentence in _GAP_WORDINGS:
        if match := pattern.search(reason):
            return topic or by_code, sentence.format(**match.groupdict()), reason
    return by_code, _VARIABLE.sub(MASK, reason), reason


def _entries(threat_model: Mapping[str, Any], gaps: Iterable[Mapping[str, Any]]) -> Iterable[tuple[str, str, str]]:
    for gap in gaps:
        yield _classify_gap(gap)
    for item in _mappings(threat_model.get("unknowns")):
        kind = _first_text(item, "kind", "scope") or "not stated"
        topic, sentence = _UNKNOWN_KINDS.get(kind, (OPEN, f"Open question: {kind.replace('_', ' ')}"))
        yield topic, sentence, _first_text(item, "statement", "question", "reason", "id")
    for asset in _mappings(threat_model.get("assets")):
        if "held_by" in asset and not asset["held_by"]:
            yield UNOWNED, UNHELD_ASSETS, _first_text(asset, "name", "id")
    for piece in _mappings(threat_model.get("pieces")):
        if "element_ids" in piece and not piece["element_ids"]:
            yield NOT_LOCATED, EMPTY_PIECES, _first_text(piece, "name", "slug", "id")


def _reason_row(sentence: str, examples: Sequence[str]) -> dict[str, Any]:
    distinct = sorted({example for example in examples if example})
    if len(distinct) == 1 and MASK in sentence:
        sentence = distinct[0]
    text = sanitize_report_text(sentence, max_len=REASON_CHARS)
    shown = [sanitize_report_text(example, max_len=EXAMPLE_CHARS) for example in distinct[:MAX_EXAMPLES]]
    shown = [example for example in dict.fromkeys(shown) if example and example != text]
    return {
        "text": text,
        "count": len(examples),
        "examples": shown,
        "more_examples": max(0, len(distinct) - MAX_EXAMPLES),
    }


def build_coverage(
    threat_model: Mapping[str, Any],
    result: Mapping[str, Any],
    *,
    gaps_path: str | None = None,
    model_path: str | None = None,
) -> dict[str, Any]:
    """The bounded, deterministic ``coverage`` part of the report payload."""
    gaps = _mappings(result.get("gaps"))
    grouped: dict[str, dict[str, list[str]]] = {}
    for topic, sentence, example in _entries(threat_model, gaps):
        grouped.setdefault(topic, {}).setdefault(sentence, []).append(example)
    topics = []
    for key, title, explanation in TOPICS:
        reasons = sorted(grouped.get(key, {}).items(), key=lambda item: (-len(item[1]), item[0]))
        if not reasons:
            continue
        topics.append({
            "key": key,
            "title": title,
            "explanation": explanation,
            "count": sum(len(examples) for _, examples in reasons),
            "reasons": [_reason_row(sentence, examples) for sentence, examples in reasons[:MAX_REASONS]],
            "more_reasons": max(0, len(reasons) - MAX_REASONS),
            "more_reasons_count": sum(len(examples) for _, examples in reasons[MAX_REASONS:]),
        })
    return {
        "reported_gaps": len(gaps),
        "open_questions": len(_mappings(threat_model.get("unknowns"))),
        "full_list": {
            "gaps": sanitize_report_path(gaps_path or "result.json"),
            "model": sanitize_report_path(model_path or "threat-model.json"),
        },
        "topics": topics,
    }


def coverage_intro(coverage: Mapping[str, Any]) -> tuple[str, ...]:
    """The sentences above the topics; the same words in every format."""
    where = coverage["full_list"]
    full_list = (
        f"Full list: \"gaps\" in {where['gaps']}, and \"unknowns\", \"assets\" and \"pieces\" in "
        f"{where['model']}, both from the threat model generation job of this run."
    )
    if not coverage["topics"]:
        return (
            "No gaps or open questions were reported. This does not show that the model is complete: "
            "something that no step looked for is not listed here.",
            full_list,
        )
    return (
        f"Reported gaps: {coverage['reported_gaps']}. Points the model itself leaves open: "
        f"{coverage['open_questions']}. What is listed here was not examined, only partly examined, or could not "
        "be decided. Missing evidence says nothing about whether a part is secure.",
        full_list,
    )


def reason_line(reason: Mapping[str, Any]) -> str:
    line = f"{reason['text']} ({reason['count']})"
    if reason["examples"]:
        line += ". For example: " + "; ".join(reason["examples"])
        if reason["more_examples"]:
            line += f"; and {reason['more_examples']} more"
    return line


def more_reasons_line(topic: Mapping[str, Any]) -> str | None:
    if not topic["more_reasons"]:
        return None
    return f"and {topic['more_reasons']} more reasons ({topic['more_reasons_count']} items); see the full list"


def coverage_blocks(coverage: Mapping[str, Any]) -> list[Block]:
    blocks: list[Block] = [
        Heading(level=2, text=COVERAGE_TITLE, anchor=COVERAGE_ANCHOR),
        *(Note(text) for text in coverage_intro(coverage)),
    ]
    for topic in coverage["topics"]:
        lines = [reason_line(reason) for reason in topic["reasons"]]
        if more := more_reasons_line(topic):
            lines.append(more)
        items: tuple[Item, ...] = (Para(topic["explanation"]), Bullets(tuple(lines)))
        blocks.append(Box(kind=BoxKind.GAP, title=f"{topic['title']} ({topic['count']})", items=items))
    return blocks


__all__ = [
    "COVERAGE_TITLE",
    "build_coverage",
    "coverage_blocks",
    "coverage_intro",
    "more_reasons_line",
    "reason_line",
]
