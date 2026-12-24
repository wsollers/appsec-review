"""The attempts of the Lean jobs behind a saved pipeline run.

The evaluation plan says which attempt of a job counts. A job starts over as a whole, so an attempt that did
not end leaves no decision, only what it cost.
"""
from __future__ import annotations

from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from itertools import pairwise
import json
from pathlib import Path
from typing import Any

from appsec_review.interchange import ProducerStatus
from appsec_review.lean.determination.inventory import SnapshotInventory
from appsec_review.lean.determination.run_record import BuildState, build_states

ROUND_JOB, MODEL_JOB = "job_lean_round_record", "job_lean_model_generation"
ENDED = frozenset({ProducerStatus.COMPLETED, ProducerStatus.COMPLETE, ProducerStatus.SUCCEEDED,
                   ProducerStatus.NOT_APPLICABLE, ProducerStatus.COMPLETED_WITH_GAPS})
# In the registry: the image that a target needs for comparing its other C++ projects.
OTHER_PROJECTS_IMAGE = "other_projects_image"
ALL_CLAIMS, STOPPED_CLAIMS, NO_CLAIM = "all", "missed_attempt", "none"
_LEAN = "job_lean_"
_EVENTS = Path("data", "logs", "pipeline.jsonl")
_SETTINGS = Path("data", "configuration", "resolved.json")
_SUMMARY = Path("out", "lean_model_generation_tool_io", "summary.json")
_INVENTORIES = Path("out", "lean_snapshot_inventory")
_ROUND = Path("out", "lean_run_record", "run.json")


@dataclass(frozen=True, slots=True)
class Attempt:
    """One attempt of a Lean job. What nobody recorded is None and never zero.

    ``counts_for`` says for which claims its work is used. Model calls come from the event log of the run, and
    ``calls_without_usage`` are those that never reported what they used.
    """

    job_id: str
    instance: str
    attempt_id: str
    status: str | None
    error: str | None
    wall_ms: int | None
    counts_for: str
    model_calls: int | None
    calls_without_usage: int
    input_tokens: int | None
    output_tokens: int | None

    @property
    def ended(self) -> bool:
        return self.status in ENDED


def attempt_folder(output: Path) -> Path | None:
    """The attempt that wrote this output, or None if the output no longer lies in its run folder."""
    folder = output.resolve().parent
    return folder if output.name == "out" and folder.parent.parent.name == ROUND_JOB and (
        folder / "claim.json").is_file() else None


def read_attempts(rounds: Sequence[Path], jobs: Iterable[str] = ()) -> tuple[Attempt, ...]:
    """Every attempt of the jobs behind the saved rounds of one run, given in order as their attempt folders.

    ``jobs`` are listed as well if no saved round could use them. A saved round is refused if an earlier one
    exists, or if jobs before it ran again without a reason that the plan allows.
    """
    root = rounds[0].parents[2]
    tried = _attempts(rounds[0].parent)
    saved = [folder for folder in tried if saved_round(folder)]
    if saved[:len(rounds)] != list(rounds):
        raise ValueError(f"{root.parent.name}: {', '.join(row.name for row in rounds)} of {ROUND_JOB} cannot count, "
                         f"because the attempts that saved a round are {', '.join(row.name for row in saved) or 'none'}")
    if problem := _forbidden_repeat(tried[:tried.index(rounds[-1]) + 1], rounds[0]):
        raise ValueError(f"{root.parent.name}: {problem}")
    used = [_behind(folder) for folder in rounds]
    names = {folder.parents[1].name for part in used for folder in part} | {row for row in jobs if row.startswith(_LEAN)}
    return _listed(root, names, used)


def attempts_without_round(run: Path) -> tuple[Attempt, ...]:
    """Every attempt of the Lean jobs of a run that saved no round that counts. None of them left a decision."""
    root = run / "jobs"
    for instance in (root / ROUND_JOB).glob("*"):
        tried = _attempts(instance)
        first = next((folder for folder in tried if saved_round(folder)), None)
        if first and not _forbidden_repeat(tried[:tried.index(first) + 1], first):
            raise ValueError(f"{run.name} has a saved round, so its answers come from there")
    return _listed(root, {folder.name for folder in root.glob(f"{_LEAN}*")}, ())


def check_contracts(run: Path, target: str, contracts_dir: str, contracts_sha256: str) -> None:
    """Refuse a run that was not told to use these contracts, read other files, or found none for its target.

    Such a run leaves every claim undecided because of how it was started, which says nothing about the pipeline.
    """
    job = json.loads((run / _SETTINGS).read_bytes())["jobs"].get(MODEL_JOB)
    if job is None:
        raise ValueError(f"{run.name} is no result: {MODEL_JOB} is not part of its configuration")
    used = {name: job["settings"][name] for name in ("target", "contracts_dir")}
    if used != {"target": target, "contracts_dir": contracts_dir}:
        raise ValueError(f"{run.name} is no result: it was started with target {used['target']!r} and contracts_dir "
                         f"{used['contracts_dir']!r}, and registered with {target!r} and {contracts_dir!r}")
    for instance in sorted((run / "jobs" / MODEL_JOB).glob("*")):
        tried = _attempts(instance)
        last = ([folder for folder in tried if _ended(folder)] or tried)[-1:]
        if any(json.loads((folder / "claim.json").read_bytes())["input_identity"] != contracts_sha256 for folder in last):
            raise ValueError(f"{run.name} is no result: its contracts are not the ones compared with the entry list")
        if any((folder / _SUMMARY).is_file() and not json.loads((folder / _SUMMARY).read_bytes())["components"]
               for folder in last):
            raise ValueError(f"{run.name} is no result: it found no contract that it could use for its target")


def check_other_projects(run: Path, image: Mapping[str, str]) -> None:
    """Refuse a run that was not told to use this image for the target's other projects, or that used another one.

    Without its packages those projects cannot be configured, and then no finding in shared code can be refuted.
    The record does not say why no image was used, so that is no reason to refuse the run.
    """
    used = json.loads((run / _SETTINGS).read_bytes())["jobs"][MODEL_JOB]["settings"].get("other_projects_tool_id")
    if used != image["tool_id"]:
        raise ValueError(f"{run.name} is no result: it was started with other_projects_tool_id {used!r}, "
                         f"and its target needs {image['tool_id']!r}")
    for folder in sorted((run / "jobs" / MODEL_JOB).glob("*/attempt_*")):
        summary = json.loads((folder / _SUMMARY).read_bytes()) if _ended(folder) and (folder / _SUMMARY).is_file() else {}
        if any(row["image"] and row["image"]["sha256"] != image["sha256"]
               for row in summary.get("other_projects", {}).values()):
            raise ValueError(f"{run.name} is no result: it compared the other projects in an image "
                             f"that is not the registered {image['name']}")


def check_builds(run_id: str, builds: Iterable[BuildState], registered: Mapping[str, Any],
                 named: Iterable[Mapping[str, Any]]) -> None:
    """Refuse a run that could not read most files of a build, but only once for each version of the code.

    Its decisions say little about the claims. If the run that takes its place fails in the same way, that is a result.
    """
    unread = [f"{row.unread_files} of {row.files} files of {row.build_profile}" for row in builds if row.mostly_unread]
    if unread and not any(row.get("builds_unread") and row.get("snapshot_id") == registered.get("snapshot_id")
                          for row in named):
        raise ValueError(f"{run_id} is no result: it could not read {', '.join(unread)}")


def builds_without_round(run: Path) -> tuple[BuildState, ...]:
    """How much of each build a run could read that saved no round."""
    return build_states(
        SnapshotInventory.from_mapping(json.loads(path.read_bytes()))
        for instance in (run / "jobs" / MODEL_JOB).glob("*")
        for folder in [folder for folder in _attempts(instance) if _ended(folder)][-1:]
        for path in (folder / _INVENTORIES).glob("*/snapshot-inventory.json"))


def _forbidden_repeat(tries: Sequence[Path], first: Path) -> str | None:
    """Why the saved round ``first``, or a later one, cannot count: jobs before it ran again without being allowed to.

    ``tries`` are the attempts of the round job, up to the last one that is asked about. Saving decides nothing, so
    an attempt that ended without a saved round may be repeated by itself.
    """
    ended = [folder for folder in tries if _ended(folder)]
    used = [_behind(folder) for folder in ended]
    repeats = [number for number, (before, after) in enumerate(pairwise(used)) if _redone(before, after)]
    if len(repeats) > 1:
        return f"jobs before {ROUND_JOB} ran again more than once"
    if any(number < ended.index(first) and not any(map(_asks_for_a_retry, used[number])) for number in repeats):
        return (f"{ROUND_JOB} had ended without a saved round, but not because a tool had failed. "
                "So the jobs before it must not run again")
    return None


def _redone(before: Iterable[Path], after: Iterable[Path]) -> bool:
    """Whether a job that had ended has another attempt now. The job that saves the round is left aside."""
    now = {folder.parent: folder for folder in after}
    return any(_ended(folder) and now.get(folder.parent, folder) != folder
               for folder in before if folder.parents[1].name != ROUND_JOB)


def _asks_for_a_retry(attempt: Path) -> bool:
    """Whether no contract got a model because a tool or the host failed. Only then does the model job say so."""
    path = attempt / "gaps.jsonl"
    return attempt.parents[1].name == MODEL_JOB and path.is_file() and any(
        json.loads(line).get("retryable") for line in path.read_text(encoding="utf-8").splitlines())


def _ended(attempt: Path) -> bool:
    return _status(attempt).get("terminal_status") in ENDED


def saved_round(attempt: Path) -> bool:
    """Whether the attempt ended with a saved round. It can also end without one if there was nothing to save."""
    return _ended(attempt) and (attempt / _ROUND).is_file()


def _listed(root: Path, names: Iterable[str], used: Sequence[set[Path]]) -> tuple[Attempt, ...]:
    calls = _model_calls(root.parent / _EVENTS)
    return tuple(_attempt(folder, used, calls) for name in sorted(names) if (root / name).is_dir()
                 for instance in sorted((root / name).iterdir()) if instance.is_dir() for folder in _attempts(instance))


def _attempts(instance: Path) -> list[Path]:
    return sorted(folder for folder in instance.glob("attempt_*") if folder.is_dir())


def _behind(attempt: Path) -> set[Path]:
    """The attempt and all attempts of Lean jobs whose output it was made from."""
    root, found, waiting = attempt.parents[2], set[Path](), [attempt]
    while waiting:
        folder = waiting.pop()
        if folder not in found:
            found.add(folder)
            claimed = json.loads((folder / "claim.json").read_bytes()).get("upstream_attempts") or {}
            waiting.extend(root / job_id / instance / name for job_id, names in claimed.items()
                           if job_id.startswith(_LEAN) for instance, name in names.items())
    return found


def _status(folder: Path) -> Mapping[str, Any]:
    """What the attempt says about its end. A process that was killed says nothing."""
    path = folder / "status.json"
    return json.loads(path.read_bytes()) if path.is_file() else {}


def _attempt(folder: Path, used: Sequence[set[Path]], calls: Mapping[tuple[str, str], Counter[str]]) -> Attempt:
    status, job_id = _status(folder), folder.parents[1].name
    spent = calls.get((job_id, folder.name))
    return Attempt(
        job_id, folder.parent.name, folder.name, status.get("terminal_status"), (status.get("error") or {}).get("type"),
        status.get("duration_ms"),
        ALL_CLAIMS if used and folder in used[0] else STOPPED_CLAIMS if any(folder in part for part in used) else NO_CLAIM,
        *((None, 0, None, None) if spent is None else (
            max(spent["started"], spent["measured"]), max(spent["started"] - spent["measured"], 0),
            spent["input_tokens"], spent["output_tokens"])))


def _model_calls(events: Path) -> dict[tuple[str, str], Counter[str]]:
    """What the event log says about the model calls of each attempt of a Lean job."""
    found: dict[tuple[str, str], Counter[str]] = {}
    if not events.is_file():
        return found
    with events.open(encoding="utf-8", errors="replace") as lines:
        for line in lines:
            if '"MODEL_CALL_' not in line or _LEAN not in line:
                continue
            try:
                event = json.loads(line)
            except json.JSONDecodeError:  # The process stopped while it wrote this line.
                continue
            if not str(event.get("job_id")).startswith(_LEAN):
                continue
            spent = found.setdefault((event["job_id"], event["attempt_id"]), Counter())
            if event["event_type"] == "MODEL_CALL_STARTED":
                spent["started"] += 1
            elif event["event_type"] == "MODEL_CALL_COMPLETED":
                tokens = {name: event["details"].get(name) for name in ("input_tokens", "output_tokens")}
                spent["measured"] += None not in tokens.values()
                spent.update({name: value or 0 for name, value in tokens.items()})
    return found


def ran_again(attempts: Iterable[Attempt]) -> tuple[str, ...]:
    """The jobs of which a later attempt is used although an earlier one had ended.

    Saving a round is not one of them. It decides nothing, and only an attempt that saved nothing may be repeated.
    """
    passed, found = set[tuple[str, str]](), set[str]()
    for row in attempts:
        if row.job_id == ROUND_JOB:
            continue
        key = row.job_id, row.instance
        if row.counts_for == NO_CLAIM:
            passed |= {key} if row.ended else set()
        elif key in passed:
            found.add(row.job_id)
    return tuple(sorted(found))
