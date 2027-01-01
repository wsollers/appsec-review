"""Two readings of finished runs: what the check cards would cost there, and what they changed between two attempts.

Both read the sealed results of ``job_owasp_control_assessment``, call no model and write nothing in the run.
"""
from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Collection, Mapping
from dataclasses import replace
import json
from pathlib import Path
from statistics import fmean
from typing import Any

from appsec_review.check_cards.answers import BatchLimits, estimate
from appsec_review.check_cards.library import Library, load_library
from appsec_review.check_cards.mapping import load_mapping
from appsec_review.check_cards.selection import Selection
from appsec_review.config.owasp import parse_resolved_settings as parse_settings
from appsec_review.graph.settings import run_configuration
from appsec_review.observability.events import PipelineLog
from appsec_review.owasp_workbench.batching import estimate_tokens
from appsec_review.owasp_workbench.card_checks import (
    READING_TOKENS, assessor_reading, card_guidance, control_questions, plan, questions_at, readings_in_one_call,
)
from appsec_review.owasp_workbench.card_report import tokens
from appsec_review.owasp_workbench.evidence import EvidenceResolver
from appsec_review.retrieval.core import RetrievalCore
from appsec_review.review.scope import accept_manifest
from appsec_review.threat_model.reference import load_reference

from .job import SOURCE_SELECTION

JOB = "job_owasp_control_assessment"
_RESULT = "independent_review/verification"


class _NoLog(PipelineLog):
    def write(self, *_args: Any, **_kwargs: Any) -> Any:
        return None


def _attempt(run_root: Path, name: str | None) -> Path:
    found = [path.parents[2] for path in (run_root / "jobs" / JOB).glob(f"*/{name or 'attempt_*'}/{_RESULT}/result.json")]
    if not found:
        raise ValueError(f"{run_root.name} has no {name or 'attempt'} of {JOB} with reviewed answers")
    return max(found, key=lambda path: path.name)


def _sealed(attempt: Path, unit: str) -> Any:
    return json.loads((attempt / unit / "result.json").read_text(encoding="utf-8"))


def _control(row: Mapping[str, Any]) -> str:
    return str(row["control_identity"]).rpartition(":")[2]


def run_settings(run_root: Path) -> Mapping[str, Any]:
    """The settings of the job that the run was started with."""
    document = run_configuration(run_root) or {}
    settings = ((document.get("jobs") or {}).get(JOB) or {}).get("settings")
    if not settings:
        raise ValueError(f"{run_root.name} has no stored settings of {JOB}")
    return settings


def _cost(library: Library, selection: Selection, answered: Mapping[str, Collection[str]], sizes: Mapping[str, int],
          read: Collection[str], profile: Mapping[str, Any], frames: Mapping[str, int]) -> dict[str, int]:
    """The cost of asking a selection in which every location has something to ask."""
    asked = selection.locations
    first = [sizes[place.id] for place in asked if place.id not in read]
    limit, calls, held, used = int(profile["max_input_tokens"]), 0, 0, 0
    for size in first:
        if not calls or held == readings_in_one_call(profile) or used + size > limit:
            calls, held, used = calls + 1, 0, frames["free_reading"]
        held, used = held + 1, used + size
    lists = estimate(
        library, selection, BatchLimits(
            max_output_tokens=int(profile["max_output_tokens"]), max_input_tokens=max(1, limit - frames["checklist"])),
        # The checklist also repeats what was recorded at the place.
        source_tokens=round(fmean(sizes[place.id] for place in asked)) + READING_TOKENS if asked else 0,
        answered=answered)
    return {"places": len(asked), "places_already_read": len(asked) - len(first), "items": lists["items"],
            "items_over_the_limit": lists["items_over_the_limit"],
            "calls": calls + lists["questions"], "free_reading_calls": calls, "checklist_calls": lists["questions"],
            "input_tokens": calls * frames["free_reading"] + sum(first) + lists["questions"] * frames["checklist"]
            + lists["input_tokens"] + lists["reread_tokens"],
            "output_tokens": len(first) * READING_TOKENS + lists["output_tokens"]}


def estimate_run(run_root: Path, *, repository_root: Path, attempt: str | None = None, max_places: int = 0,
                 settings: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """What the cards would ask in each component of a finished run, and which controls would be asked for the first time.

    The estimate has no claims in it: how many problems a model raises, and so how many reviews follow, is not known
    before. Whether outside input reaches a place is not worked out either; it only matters when a limit acts. Then the
    job may keep other places than the estimate, but not more.

    Source that several components own is read and asked once. The total counts it once. A component counts all that is
    asked about its own source, so the components add up to more than the total.
    """
    run_root = Path(run_root).resolve()
    folder, stored = _attempt(run_root, attempt), settings or run_settings(run_root)
    typed = parse_settings(stored)
    typed = replace(typed, check_cards=replace(typed.check_cards, enabled=True, max_places=max_places))
    profile, library = stored["model"], load_library()
    manifest = _sealed(folder, "load_inputs/characterization")["retrieval_manifest"]
    review = _sealed(folder, _RESULT)
    packages = _sealed(folder, "build_packages/batching")["packages"]
    rows = [row for row in _sealed(folder, "build_matrix/applicability")["rows"] if row["outcome"] != "not_applicable"]
    level = int(_sealed(folder, "select_profiles/standards_selection")["selection"]["policy"]["asvs_level"])
    frames = {kind: estimate_tokens(card_guidance(repository_root, kind)[2]) for kind in ("free_reading", "checklist")}
    path = run_root / manifest["path"]
    core = RetrievalCore(run_root.parent, run_root.name, manifest_path=path, manifest_sha256=manifest["sha256"],
                         selection=SOURCE_SELECTION, log=_NoLog(run_root))
    try:
        resolver = EvidenceResolver(core, accept_manifest(
            run_root, manifest_path=path, manifest_sha256=core.manifest_sha256,
            dispositions=typed.source_dispositions, selection=core.selection), max_source_lines=typed.max_source_lines)
        todo = plan(resolver, library, load_mapping(library), load_reference(repository_root), settings=typed,
                    packages=packages, batch_results=review["batch_results"], results=review["verified_results"],
                    components={str(row["component_id"]) for row in rows}, asvs_level=level,
                    assessed={(str(row["component_id"]), _control(row)) for row in rows})
        places = [place for place in todo.selection.locations if todo.to_ask(place.id)]
        once, sizes, read = todo.once, {}, set()
        for place in once.selection.locations:
            entry = todo.found.places[place.id]
            size = estimate_tokens(resolver.materialize(
                entry.identity, component_id=place.component, locator=entry.locator)["excerpt"])
            sizes.update(dict.fromkeys(once.owners[place.id], size))
            if assessor_reading(run_root, place.id, questions_at(todo, place.id)):
                read.update(once.owners[place.id])
    finally:
        core.close()
    before = control_questions(packages, review["batch_results"], review["verified_results"])
    places_of: dict[str, list[Any]] = defaultdict(list)
    for place in places:
        places_of[place.component].append(place)
    located, asks, cut = {place.id: place for place in todo.selection.locations}, defaultdict(set), defaultdict(set)
    left_out: dict[str, Counter[str]] = defaultdict(Counter)
    limited: dict[tuple[str, str], list[str]] = defaultdict(list)
    items = library.items
    for due in todo.selection.due:
        if due.left_out:
            left_out[due.component][due.left_out] += 1
        if due.left_out == "limit":
            limited[due.component, due.card].append(due.subject)
        elif due.left_out or due.item not in todo.to_ask(due.subject):
            continue
        place = located[due.subject]
        for kind, names in (("full", items[due.item].controls), ("part", items[due.item].partial)):
            (cut if due.left_out else asks)[due.component, kind].update(
                name for name in names if library.control_applies(name, place.facts, place.language))
    carded = {name for item in items.values() for name in (*item.controls, *item.partial)}
    components = {}
    for component in sorted({str(row["component_id"]) for row in rows}):
        done = [item for item in before.get(component, ()) if item.state == "answered"]
        unasked = {_control(row) for row in rows if row["component_id"] == component and row["standard"] == "ASVS"} - {
            item.key.split(" ")[0] for item in done}
        new = unasked & asks[component, "full"]
        in_part = unasked & asks[component, "part"] - new
        by_limit = unasked & (cut[component, "full"] | cut[component, "part"]) - new - in_part
        components[component] = {
            **_cost(library, replace(todo.selection, locations=tuple(places_of[component])), todo.answered, sizes, read,
                    profile, frames),
            "items_left_out": dict(sorted(left_out[component].items())),
            "left_out_by_the_limit": {card: {"places": len(set(subjects)), "items": len(subjects)}
                                      for (name, card), subjects in sorted(limited.items()) if name == component},
            "control_questions_answered": len(done), "controls_not_asked": len(unasked),
            "controls_asked_by_cards": sorted(new), "controls_asked_by_cards_in_part": sorted(in_part),
            "controls_left_out_by_the_limit": sorted(by_limit),
            "controls_without_a_place": sorted((unasked & carded) - new - in_part - by_limit),
            "controls_without_a_card": sorted(unasked - carded)}
    return {"schema": "appsec-review/check-cards-estimate/1", "run_id": run_root.name, "attempt": folder.name,
            "card_release": library.release_id, "max_places": max_places, "model": str(profile["model"]),
            "components": components, "total": _cost(library, once.selection, {}, sizes, read, profile, frames),
            "gaps": sorted({reason for found in todo.found.gaps.values() for reason in found})}


def _outcome(run_root: Path, attempt: str | None, judged: Mapping[str, str]) -> dict[str, Any]:
    folder = _attempt(Path(run_root).resolve(), attempt)
    review, joined = _sealed(folder, _RESULT), _sealed(folder, "deterministic_join/join")["joined"]["results"]
    inputs, cards = _sealed(folder, "load_inputs/characterization"), review.get("check_cards")
    problems = sorted(f"{row['component_id']} {_control(row)}" for row in joined
                      if row["control_status"] == "not_satisfied" and row["lead_eligible"])
    raised: Counter[str] = Counter(confirmed=0, refuted=0, not_decided=0)
    undecided = 0
    for batch in review["batch_results"]:
        for row in batch.get("results", ()):
            for item in row.get("obligations", ()):
                second = (item.get("independent_assessment") or {}).get("outcome")
                answered = item["obligation"]["obligation_id"] in (
                    (batch["worker"].get("answered_by") or {}).get(row["row_id"]) or {})
                undecided += answered and item["final_outcome"] == "cannot_verify"
                if item["outcome"] == "not_satisfied":
                    raised["confirmed" if item["final_outcome"] == "not_satisfied" else
                           "refuted" if second == "satisfied" else "not_decided"] += 1
    attempts = [attempt for batch in review["batch_results"] for side in ("worker", "independent_review")
                for attempt in (batch.get(side) or {}).get("attempts", ())]
    summary = cards["summary"] if cards else None
    return {
        "run_id": Path(run_root).resolve().name, "attempt": folder.name,
        "target_snapshot": inputs["retrieval_manifest"]["target_snapshot"], "with_cards": cards is not None,
        "problems": problems, "judged": dict(Counter(judged.get(name, "not_judged") for name in problems)),
        "raised_by_control_questions": dict(raised), "control_questions_undecided": undecided,
        "raised_by_cards": summary and summary["total"]["problem_found"],
        "card_answers": summary and summary["total"]["outcomes"],
        "cost": {"control_questions": tokens(attempts), **(summary["cost"] if summary else {})}}


def compare(without: Path, with_cards: Path, *, attempts: tuple[str | None, str | None] = (None, None),
            judged: Mapping[str, str] | None = None) -> dict[str, Any]:
    """Two attempts on the same target, one without the cards and one with them.

    ``judged`` names reported problems (``"<component> <control>"``) as ``real`` or ``false_alarm``. Nothing in a run
    can say that, so a problem without a judgement is counted as ``not_judged``.
    """
    unknown = set((judged or {}).values()) - {"real", "false_alarm"}
    if unknown:
        raise ValueError(f"a problem is judged real or false_alarm, not {', '.join(sorted(unknown))}")
    first, second = (_outcome(path, attempt, judged or {})
                     for path, attempt in zip((without, with_cards), attempts, strict=True))
    if first["target_snapshot"] != second["target_snapshot"]:
        raise ValueError("the two attempts reviewed different source")
    if first["with_cards"] or not second["with_cards"]:
        raise ValueError("the first attempt must be without the check cards and the second with them")
    before, after = set(first["problems"]), set(second["problems"])
    return {"schema": "appsec-review/check-cards-comparison/1", "without": first, "with": second,
            "only_with_cards": sorted(after - before), "only_without_cards": sorted(before - after)}


def render_estimate(report: Mapping[str, Any]) -> str:
    """The estimate as text, the largest component first."""
    def line(name: str, row: Mapping[str, Any]) -> str:
        return (f"{name}: {row['calls']} calls ({row['free_reading_calls']} free readings, {row['checklist_calls']} "
                f"checklists), {row['items']} items at {row['places']} places ({row['places_already_read']} already read), "
                f"{row['input_tokens']:,} input and {row['output_tokens']:,} output tokens")

    out = [f"{report['run_id']} {report['attempt']}, cards {report['card_release']}, model {report['model']}",
           line("All components", report["total"]),
           "Source that several components own counts once above, and in each of them below."]
    for name, row in sorted(report["components"].items(), key=lambda item: (-item[1]["calls"], item[0])):
        out += [line(name, row),
                f"  {row['controls_not_asked']} controls had no answered question; the cards ask "
                f"{len(row['controls_asked_by_cards'])} of them, and {len(row['controls_asked_by_cards_in_part'])} in part",
                f"  Not asked, left out by the limit: {' '.join(row['controls_left_out_by_the_limit']) or 'none'}",
                f"  Not asked, no place found: {' '.join(row['controls_without_a_place']) or 'none'}",
                f"  Not asked, no card has a question: {' '.join(row['controls_without_a_card']) or 'none'}"]
        if row["items_left_out"]:
            out.append("  Left out: " + ", ".join(f"{count} {reason}" for reason, count in row["items_left_out"].items()))
        if row["left_out_by_the_limit"]:
            out.append("  Not checked because of the limit: " + ", ".join(
                f"{card} {found['items']} at {found['places']} places" for card, found in row["left_out_by_the_limit"].items()))
    out += [f"Places may be missing: {reason}" for reason in report["gaps"]]
    return "\n".join([*out, "Not included: reasoning tokens, retries, and the review of each problem that is raised."])


def render_comparison(report: Mapping[str, Any]) -> str:
    """The comparison as text."""
    def line(name: str, row: Mapping[str, Any]) -> str:
        raised = Counter(row["raised_by_control_questions"])
        cards = row["raised_by_cards"] or {}
        raised.update(confirmed=cards.get("confirmed", 0), refuted=cards.get("refuted", 0),
                      not_decided=cards.get("raised_not_confirmed", 0))
        undecided = row["control_questions_undecided"] + (row["card_answers"] or {}).get("could_not_tell", 0)
        cost = Counter[str]()
        for part in row["cost"].values():
            cost.update(part)
        judged = ", ".join(f"{count} {word}" for word, count in sorted(row["judged"].items()))
        return (f"{name}: {row['run_id']} {row['attempt']}\n  {len(row['problems'])} controls reported as failed"
                f"{f' ({judged})' if judged else ''}\n  Problems raised: {raised['confirmed']} confirmed, {raised['refuted']} "
                f"refuted, {raised['not_decided']} not decided; {undecided} questions without a clear answer\n  "
                f"{cost['calls']} calls, {cost['input_tokens']:,} input and {cost['output_tokens']:,} output tokens"
                f"{f' ({cost_gap} calls reported no tokens)' if (cost_gap := cost['calls_without_usage']) else ''}")

    return "\n".join([line("Without cards", report["without"]), line("With cards", report["with"]),
                      f"Only with cards: {', '.join(report['only_with_cards']) or 'none'}",
                      f"Only without cards: {', '.join(report['only_without_cards']) or 'none'}"])
