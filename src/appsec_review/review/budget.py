"""Persistent launch admission, usage receipts, and versioned execution timing.

``reserve_call`` atomically admits one turn and the requested input/output maxima, counting
known spend, live reservations, and liabilities for missing reports. Admission is nonblocking:
reservation pressure can disappear after settlement; actual exhaustion remains sticky.
This is a soft *launch* bound, never a hard billed-cost guarantee. Provider overruns are retained,
cache tokens are reported separately (not subtracted), and replay never adds new billed tokens.
The original token snapshot fields are known partial sums; ``actual_*`` totals are None when
incomplete. Missing reports retain the corresponding reservation as an admission liability.

The legacy ``charge`` interface remains available but cannot provide atomic call admission.
V1 documents keep their schema, counters and wall-clock timing; their historical token totals
cannot be certified complete (``historical_usage_quality="legacy_unverified"``). New documents
use accounting v2. Default timing is still
``wall_clock_v1`` for existing callers. New runs explicitly opt into ``active_v2``: register an
immutable run/attempt owner with ``resume_execution`` and close it with ``pause_execution``.
Time is the union of active owners, not their sum. Reopening never resets spend or timing.
An owner cannot restart after cessation; a resumed runtime attempt needs a new immutable ID.

``cessation_evidence`` is a trusted caller's reference to existing run/attempt evidence proving
that the named owner and its dispatches stopped. This module does not infer runtime lifecycle,
verify worker liveness, reclaim by age, or backdate pauses. ``reconcile_owner`` closes abandoned
owners, retaining unknown dispatch liability unless the caller positively proves no dispatch.
Settlements and owner closures are append-only receipts within the atomic budget document, which hands its
closed rows over to sealed parts (``budget_archive``) so that a write costs the same after any number of calls.

``for_run`` imports the old runtime layout, ``attempts/attempt_NNNN/budget/budget.json``,
once under the destination and source locks. Only original v1 ledgers with matching terminal
attempt claim/status evidence are unambiguous imports. Distinct attempts' counters are summed,
the earliest wall-clock start is retained, and exact source/claim/status hashes are pinned.
Source changes, newly appearing ledgers, missing evidence, nonterminal attempts, different
limits, or preexisting unlinked destination spend fail explicitly rather than resetting or
guessing. Import never modifies the attempt ledgers or silently opts history into active time.
``for_run(..., new_timing_mode="active_v2")`` opts only genuinely new runs into active timing,
preserving existing/imported timing. In contrast, ``timing_mode`` is an exact-mode assertion.
"""
from __future__ import annotations

import atexit
import copy
from collections.abc import Callable, Iterable, Iterator
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass, field
from datetime import datetime
import hashlib
import json
import math
import os
from pathlib import Path
import re
import threading
import time
from typing import Any, Literal, Mapping
from uuid import uuid4

from appsec_review.config.inference_review import BudgetSettings
from appsec_review.config.limits import ALL
from appsec_review.inference.errors import ExecutionContractError
from appsec_review.inference.usage import Usage, token_count
from appsec_review.review.budget_archive import (
    ROWS_PER_PART, BudgetArchive, accumulate_settlement, empty_settlement_sums, union)
from appsec_review.review.models import Lane
from appsec_review.stall import StallClock, work_finished
from appsec_review.storage import FileLock, LockUnavailable, atomic_json, bounded_file_lock


BUDGET_SCHEMA_V1 = "appsec-review/inference-review-budget/1"
BUDGET_SCHEMA = "appsec-review/inference-review-budget/2"
TimingMode = Literal["wall_clock_v1", "active_v2"]
BUDGET_DIRECTORY = Path("data") / "jobs" / "job_inference_security_review" / "budget"
USAGE_COUNTERS = ("model_turns", "input_tokens", "output_tokens", "retrieval_queries")
# Usage counter -> the job ceiling that bounds it, in the order exhaustion is reported.
_CEILINGS = (("model_turns", "max_model_turns"), ("input_tokens", "max_input_tokens"),
             ("output_tokens", "max_output_tokens"), ("retrieval_queries", "max_retrieval_queries"))
_TOKENS = ("input_tokens", "output_tokens", "cache_tokens")
_KNOWN = (*USAGE_COUNTERS, "cache_tokens")
_EXHAUSTION = {ceiling for _, ceiling in _CEILINGS} | {"budget_team_packages", "timeout_seconds",
                                                      "stage_stall_seconds"}
_LEGACY_FIELDS = {"schema", "limits", "started_at", "team_packages", "exhausted", *USAGE_COUNTERS}
_LEGACY_PATH = re.compile(
    r"data/jobs/job_inference_security_review/attempts/attempt_[0-9]{4}/budget/budget\.json")
_REALTIME_CLOCK = time.time
_MAX_SYSTEM_CLOCK_SLEW_SECONDS = 60.0
_UNSET = object()
_TOUCHED_BUDGETS: set[Path] = set()
_TOUCHED_BUDGETS_LOCK = threading.Lock()


def _reset_budget_locks_after_fork() -> None:
    global _TOUCHED_BUDGETS_LOCK
    _TOUCHED_BUDGETS_LOCK = threading.Lock()
    _TOUCHED_BUDGETS.clear()


if hasattr(os, "register_at_fork"):
    os.register_at_fork(after_in_child=_reset_budget_locks_after_fork)


def _sync_touched_budgets() -> None:
    with _TOUCHED_BUDGETS_LOCK:
        paths = sorted(_TOUCHED_BUDGETS)
        _TOUCHED_BUDGETS.clear()
    for path in paths:
        try:
            with path.open("rb") as stream:
                os.fsync(stream.fileno())
        except OSError:
            continue


atexit.register(_sync_touched_budgets)


@contextmanager
def _short_file_lock(path: Path, timeout_seconds: int):
    """Acquire a kernel lock with microsecond exponential backoff rather than 50ms sleep polling."""
    lock = FileLock(path)
    deadline = time.monotonic() + timeout_seconds
    delay = 0.00005
    while True:
        try:
            lock.__enter__()
            break
        except LockUnavailable:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise
            time.sleep(min(delay, remaining))
            delay = min(delay * 2.0, 0.001)
    try:
        yield
    finally:
        lock.__exit__(None, None, None)


def _publish_private_bytes(target: Path, payload: bytes) -> tuple[int, int, int, int]:
    """Write a worker-private .tmp-<hex>.json file and publish atomically via os.replace."""
    parent = target.parent
    parent.mkdir(parents=True, exist_ok=True)
    tmp_path = parent / f".tmp-{os.urandom(16).hex()}.json"
    fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        view = memoryview(payload)
        written = 0
        while written < len(view):
            written += os.write(fd, view[written:])
        coarse_ns = os.fstat(fd).st_mtime_ns
        fine_ns = time.time_ns()
        if fine_ns == coarse_ns:
            fine_ns += 1
        os.utime(fd, ns=(fine_ns, fine_ns))
    except BaseException:
        os.close(fd)
        try:
            os.unlink(tmp_path)
        except FileNotFoundError:
            pass
        raise
    os.close(fd)
    try:
        os.replace(tmp_path, target)
    except BaseException:
        try:
            os.unlink(tmp_path)
        except FileNotFoundError:
            pass
        raise
    with _TOUCHED_BUDGETS_LOCK:
        _TOUCHED_BUDGETS.add(target)
    stat = target.stat()
    return (stat.st_dev, stat.st_ino, stat.st_mtime_ns, stat.st_size)


def _identity(value: object, name: str) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > 1024:
        raise ExecutionContractError(f"{name} must be a nonempty bounded evidence identity")
    return value


def _number(value: object) -> bool:
    try:
        return type(value) in (int, float) and math.isfinite(value) and value >= 0
    except OverflowError:
        return False


def _counts(value: object, keys: Iterable[str]) -> bool:
    return (isinstance(value, dict) and set(value) == set(keys)
            and all(type(v) is int and v >= 0 for v in value.values()))


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ExecutionContractError("duplicate job budget field")
        result[key] = value
    return result


def _instant(value: object) -> datetime:
    if not isinstance(value, str):
        raise ExecutionContractError("invalid attempt evidence timestamp")
    try:
        instant = datetime.fromisoformat(value)
    except ValueError as exc:
        raise ExecutionContractError("invalid attempt evidence timestamp") from exc
    if instant.tzinfo is None:
        raise ExecutionContractError("attempt evidence timestamp needs a timezone")
    return instant


@dataclass(frozen=True, slots=True)
class BudgetSnapshot:
    team_packages: Mapping[str, int]     # per lane value
    model_turns: int
    input_tokens: int
    output_tokens: int
    retrieval_queries: int
    started_at: float
    exhausted: str | None                # the first ceiling reached, or None
    accounting_version: int = 2
    timing_mode: str = "wall_clock_v1"
    elapsed_seconds: float = 0.0
    active_execution_seconds: float = 0.0
    active_owners: tuple[str, ...] = ()
    cache_tokens: int = 0
    actual_input_tokens: int | None = None
    actual_output_tokens: int | None = None
    actual_cache_tokens: int | None = None
    unknown_usage: Mapping[str, int] = field(default_factory=dict)
    historical_usage_complete: bool = True
    historical_usage_quality: str = "versioned"
    reserved_model_turns: int = 0
    reserved_input_tokens: int = 0
    reserved_output_tokens: int = 0
    liability_input_tokens: int = 0
    liability_output_tokens: int = 0
    replayed_model_turns: int = 0
    replayed_input_tokens: int = 0
    replayed_output_tokens: int = 0
    replayed_cache_tokens: int = 0
    replayed_unknown_usage: Mapping[str, int] = field(default_factory=dict)
    live_reservations: int = 0
    imported_ledgers: Mapping[str, str] = field(default_factory=dict)


class JobBudget:
    """One file lock serializes every check/reserve/settle across instances and processes.

    Active timing uses the supplied shared, durable wall clock only between explicit owner
    transitions. Clock regression fails explicitly rather than erasing elapsed execution.
    ``timing_mode=None`` adopts the persisted mode, or wall-clock for a newly created budget;
    passing a different mode for an existing budget is an error, not a timing migration.
    """

    def __init__(self, root: Path, limits: BudgetSettings, *, lock_timeout_seconds: int = 60,
                 clock: Callable[[], float] | None = None,
                 timing_mode: TimingMode | None = None, _run_root: Path | None = None,
                 _new_timing_mode: TimingMode = "wall_clock_v1") -> None:
        self.root = Path(root)
        self.limits = limits
        self.state_path = self.root / "budget.json"
        self.lock_path = self.root / "budget.lock"
        self.lock_timeout_seconds = lock_timeout_seconds
        self._system_clock = clock is None or clock is _REALTIME_CLOCK or clock is time.time
        self.clock = time.time if clock is None else clock
        if (timing_mode not in (None, "wall_clock_v1", "active_v2")
                or _new_timing_mode not in ("wall_clock_v1", "active_v2")):
            raise ExecutionContractError("unsupported budget timing mode")
        # Kept in memory: time in which the host slept is no stall. Several ledgers of one job may be open at once
        # (one per lane); each has its clock, and ``work_finished`` moves them all.
        self._stall = StallClock(
            limits.stage_stall_seconds, time.monotonic if self._system_clock else self.clock
        ) if limits.stage_stall_seconds else None
        self.timing_mode = timing_mode
        self._new_timing_mode = _new_timing_mode
        self._run_root = Path(_run_root).resolve() if _run_root is not None else None
        self._thread_lock = threading.Lock()
        self._cond = threading.Condition(self._thread_lock)
        self._acquiring_lock = False
        self._flushing = False
        self._flush_error: BaseException | None = None
        self._generation = 0
        self._written_generation = 0
        self._cached_state: dict[str, Any] | None = None
        self._cached_stat: tuple[int, int, int, int] | None = None
        self._cached_attempts_sig: Any = _UNSET
        self._settlement_sums: dict[str, Any] = empty_settlement_sums()
        self._encoded_settlements: dict[str, str] = {}
        self._archive = BudgetArchive(self.root, check=self._validate_settled, write=_publish_private_bytes)
        self._launches = dict.fromkeys(Lane, 0)
        self._launch_lock = threading.Lock()
        self._transact(lambda state, sums, now: (None, False))

    @classmethod
    def for_run(cls, run_root: Path, limits: BudgetSettings, *,
                new_timing_mode: TimingMode = "wall_clock_v1", **kwargs: Any) -> "JobBudget":
        """Open a cumulative run ledger, including identity-pinned original attempt budgets.

        Keywords are the constructor's lock timeout, clock and optional timing_mode. Existing
        wall-clock history cannot opt into active_v2; an omitted mode adopts the persisted mode.
        new_timing_mode applies only with no existing run/attempt ledger, so callers can enable
        active timing for new runs without probing paths or reinterpreting resumed history.
        Repeated/concurrent opens verify imports but never sum a source a second time.
        """
        root = Path(run_root).resolve()
        return cls(root / BUDGET_DIRECTORY, limits, _run_root=root, _new_timing_mode=new_timing_mode, **kwargs)

    def _initialize_accounting(self, state: dict[str, Any], *, legacy: bool) -> None:
        state.update(
            accounting_version=2,
            direct_usage={**{name: state[name] for name in USAGE_COUNTERS}, "cache_tokens": 0},
            direct_unknown={name: 0 for name in _TOKENS},
            historical_usage_complete=not legacy,
            reservations={}, settlements={}, ceased_owners={}, legacy_imports={},
            timing={"mode": "wall_clock_v1" if legacy else self.timing_mode or self._new_timing_mode,
                    "active_seconds": 0.0, "active_since": None, "owners": {},
                    "last_observed_at": state["started_at"]},
        )

    def _legacy_ledger(self, value: Any) -> None:
        self._validate_base(value)
        if value["schema"] != BUDGET_SCHEMA_V1 or set(value) != _LEGACY_FIELDS:
            raise ExecutionContractError("only original v1 attempt ledgers can be imported unambiguously")

    def _clamp_system_clock(self, now: float, floor: float) -> float:
        if self._system_clock and now < floor and (floor - now) <= _MAX_SYSTEM_CLOCK_SLEW_SECONDS:
            return floor
        return now

    def _import_attempts(self, state: dict[str, Any], now: float, *, fresh: bool, locks: ExitStack) -> float:
        if self._run_root is None:
            return now
        attempts = self._run_root / BUDGET_DIRECTORY.parent / "attempts"
        if attempts.resolve() != attempts:
            raise ExecutionContractError("legacy attempt directory is not run-owned")
        attempt_entries = (
            sorted(
                (entry for entry in attempts.iterdir() if not entry.name.startswith(".tmp-")),
                key=lambda item: item.name,
            )
            if attempts.is_dir()
            else []
        )
        budget_dirs = [
            entry / "budget"
            for entry in attempt_entries
            if (entry / "budget").exists() or (entry / "budget").is_symlink()
        ]
        if any(
            not directory.is_dir() or not (directory / "budget.json").is_file()
            for directory in budget_dirs
        ):
            raise ExecutionContractError("legacy budget directory changed: missing its ledger")
        sources = sorted(directory / "budget.json" for directory in budget_dirs)
        expected = state.get("legacy_imports")
        if not isinstance(expected, dict):
            raise ExecutionContractError("missing legacy import identity registry")
        paths = {source.relative_to(self._run_root).as_posix(): source for source in sources}
        if not fresh and set(paths) != set(expected):
            raise ExecutionContractError("legacy attempt ledger set changed; explicit reconciliation required")
        if not sources:
            return now
        if fresh and self.timing_mode is None:
            state["timing"]["mode"] = "wall_clock_v1"
        if state["timing"]["mode"] != "wall_clock_v1":
            raise ExecutionContractError("legacy attempt wall-clock history cannot be reinterpreted")
        imports: dict[str, Any] = {}
        inodes: set[tuple[int, int]] = set()
        if sources:
            for relative, source in paths.items():
                if not _LEGACY_PATH.fullmatch(relative) or source.resolve() != source or not source.is_file():
                    raise ExecutionContractError("invalid run-owned legacy budget path")
                stat = source.stat()
                inode = (stat.st_dev, stat.st_ino)
                if inode in inodes:
                    raise ExecutionContractError("aliased legacy ledgers cannot be counted as separate attempts")
                inodes.add(inode)
                if (source.parent / "budget.lock").is_symlink():
                    raise ExecutionContractError("legacy budget lock must be run-owned")
                locks.enter_context(_short_file_lock(source.parent / "budget.lock", self.lock_timeout_seconds))
            for relative, source in paths.items():
                attempt = source.parent.parent
                documents: dict[str, Any] = {}
                hashes: dict[str, str] = {}
                for label, path in (("ledger", source), ("claim", attempt / "claim.json"),
                                    ("status", attempt / "status.json")):
                    if path.resolve() != path or not path.is_file():
                        raise ExecutionContractError("legacy budget requires run-owned claim/status evidence")
                    try:
                        content = path.read_bytes()
                        documents[label] = json.loads(content, object_pairs_hook=_unique_object)
                    except (ValueError, UnicodeError) as exc:
                        raise ExecutionContractError("malformed legacy attempt evidence") from exc
                    hashes[f"{label}_sha256"] = hashlib.sha256(content).hexdigest()
                ledger, claim, status = (documents[key] for key in ("ledger", "claim", "status"))
                self._legacy_ledger(ledger)
                now = self._clamp_system_clock(now, ledger["started_at"])
                if ledger["started_at"] > now:
                    raise ExecutionContractError("legacy budget starts after the current clock")
                identity = {"run_id": self._run_root.name, "job_id": BUDGET_DIRECTORY.parent.name,
                            "attempt_id": attempt.name}
                if (not isinstance(claim, dict) or not isinstance(status, dict)
                        or any(claim.get(key) != value or status.get(key) != value for key, value in identity.items())
                        or claim.get("schema") != "appsec-review/attempt-claim/1"
                        or claim.get("attempt_path") != attempt.relative_to(self._run_root).as_posix()
                        or status.get("status") not in ("SUCCEEDED", "COMPLETED_WITH_GAPS", "FAILED", "DEGRADED")
                        or status.get("started_at") != claim.get("started_at")):
                    raise ExecutionContractError("legacy budget has no matching terminal attempt evidence")
                if _instant(status.get("completed_at")) < _instant(claim.get("started_at")):
                    raise ExecutionContractError("legacy attempt evidence timestamps conflict")
                imported = {**hashes, "ledger": ledger}
                if not fresh and expected[relative] != imported:
                    raise ExecutionContractError("immutable legacy import identity changed")
                imports[relative] = imported
            if fresh:
                state["legacy_imports"] = imports
                state["started_at"] = min(item["ledger"]["started_at"] for item in imports.values())
                state["historical_usage_complete"] = False
                for lane in state["team_packages"]:
                    state["team_packages"][lane] = sum(item["ledger"]["team_packages"][lane]
                                                       for item in imports.values())
                state["exhausted"] = next((item["ledger"]["exhausted"] for item in imports.values()
                                           if item["ledger"]["exhausted"] is not None), None)
                known, _, _, _, _, _ = self._totals(state)
                state.update({name: known[name] for name in USAGE_COUNTERS})
        return now

    def _validate_base(self, state: Any) -> None:
        if not isinstance(state, dict) or state.get("schema") not in (BUDGET_SCHEMA, BUDGET_SCHEMA_V1):
            raise ExecutionContractError("unsupported job budget schema")
        if json.dumps(state.get("limits"), sort_keys=True) != json.dumps(self.limits.recorded(), sort_keys=True):
            raise ValueError("job budget was opened with different limits")
        if (not _counts({k: state.get(k) for k in USAGE_COUNTERS}, USAGE_COUNTERS)
                or not _counts(state.get("team_packages"), (lane.value for lane in Lane))
                or not _number(state.get("started_at"))
                or not (state.get("exhausted") is None or isinstance(state.get("exhausted"), str)
                        and state["exhausted"] in _EXHAUSTION)
                or "exhausted" not in state):
            raise ExecutionContractError("malformed job budget counters")

    @staticmethod
    def _validate_reservation(value: Any) -> None:
        if (not isinstance(value, dict)
                or set(value) != {"owner_id", "input_tokens", "output_tokens", "replay"}
                or not _counts({k: value.get(k) for k in _TOKENS[:2]}, _TOKENS[:2])
                or type(value.get("replay")) is not bool):
            raise ExecutionContractError("malformed job budget reservation")
        _identity(value["owner_id"], "owner_id")

    @classmethod
    def _validate_settled(cls, settlements: Mapping[str, Any], ceased_owners: Mapping[str, Any]) -> None:
        for owner, closure in ceased_owners.items():
            _identity(owner, "owner_id")
            if (not isinstance(closure, dict) or set(closure) != {"evidence", "dispatched"}
                    or closure["dispatched"] is not None and type(closure["dispatched"]) is not bool):
                raise ExecutionContractError("malformed owner cessation")
            _identity(closure["evidence"], "cessation_evidence")
        for identifier, receipt in settlements.items():
            _identity(identifier, "reservation_id")
            if (not isinstance(receipt, dict)
                    or set(receipt) != {"reservation", "usage", "dispatched", "cessation_evidence"}
                    or type(receipt["dispatched"]) is not bool):
                raise ExecutionContractError("malformed job budget settlement")
            cls._validate_reservation(receipt["reservation"])
            usage = receipt["usage"]
            if (not isinstance(usage, dict) or set(usage) != {*_TOKENS, "source", "unavailable_reason"}
                    or usage["source"] not in ("provider", "replay")
                    or any(v is not None and token_count(v) is None
                           for v in (usage[name] for name in _TOKENS))
                    or usage["unavailable_reason"] is not None
                    and not isinstance(usage["unavailable_reason"], str)):
                raise ExecutionContractError("malformed settled usage")
            if (receipt["reservation"]["replay"] and usage["source"] != "replay"
                    or not receipt["dispatched"] and any(usage[name] is not None for name in _TOKENS)):
                raise ExecutionContractError("inconsistent settlement provenance")
            if receipt["cessation_evidence"] is not None:
                _identity(receipt["cessation_evidence"], "cessation_evidence")
                closure = ceased_owners.get(receipt["reservation"]["owner_id"])
                if closure != {"evidence": receipt["cessation_evidence"],
                               "dispatched": receipt["dispatched"]}:
                    raise ExecutionContractError("settlement has no matching cessation evidence")

    def _ceased(self, state: Mapping[str, Any], owner_id: str) -> bool:
        return owner_id in state["ceased_owners"] or self._archive.ceased(owner_id)

    def _validate(self, state: dict[str, Any]) -> None:
        self._validate_base(state)
        if (type(state.get("accounting_version")) is not int or state["accounting_version"] != 2
                or not _counts(state.get("direct_usage"), _KNOWN)
                or not _counts(state.get("direct_unknown"), _TOKENS)
                or type(state.get("historical_usage_complete")) is not bool
                or any(not isinstance(state.get(name), dict)
                       for name in ("reservations", "settlements", "ceased_owners", "timing", "legacy_imports"))):
            raise ExecutionContractError("malformed job budget accounting")
        for path, imported in state["legacy_imports"].items():
            if (not _LEGACY_PATH.fullmatch(path) or not isinstance(imported, dict)
                    or set(imported) != {"ledger_sha256", "claim_sha256", "status_sha256", "ledger"}
                    or any(not isinstance(imported[key], str) or not re.fullmatch("[0-9a-f]{64}", imported[key])
                           for key in ("ledger_sha256", "claim_sha256", "status_sha256"))):
                raise ExecutionContractError("malformed legacy budget import identity")
            self._legacy_ledger(imported["ledger"])
        if state["legacy_imports"] and (
                state["historical_usage_complete"] or state["timing"].get("mode") != "wall_clock_v1"
                or state["started_at"] != min(v["ledger"]["started_at"] for v in state["legacy_imports"].values())):
            raise ExecutionContractError("legacy imported timing/history cannot be reinterpreted")
        reservations, settlements = state["reservations"], state["settlements"]
        if reservations.keys() & settlements.keys():
            raise ExecutionContractError("reservation is both live and settled")
        self._validate_settled(settlements, state["ceased_owners"])
        for identifier, reservation in reservations.items():
            _identity(identifier, "reservation_id")
            self._validate_reservation(reservation)
            if self._ceased(state, reservation["owner_id"]):
                raise ExecutionContractError("ceased owner still has live reservations")
        timing = state["timing"]
        if (set(timing) != {"mode", "active_seconds", "active_since", "owners", "last_observed_at"}
                or timing["mode"] not in ("wall_clock_v1", "active_v2")
                or not _number(timing["active_seconds"]) or not _number(timing["last_observed_at"])
                or not isinstance(timing["owners"], dict)
                or timing["active_since"] is not None and not _number(timing["active_since"])):
            raise ExecutionContractError("malformed budget timing")
        if (self.timing_mode is not None and timing["mode"] != self.timing_mode
                or state["schema"] == BUDGET_SCHEMA_V1
                and (timing["mode"] != "wall_clock_v1" or state["historical_usage_complete"])):
            raise ExecutionContractError("existing budget timing/history cannot be reinterpreted")
        for owner, interval in timing["owners"].items():
            _identity(owner, "owner_id")
            if (not isinstance(interval, dict) or set(interval) != {"started_at", "stopped_at"}
                    or not _number(interval["started_at"])
                    or interval["stopped_at"] is not None and
                    (not _number(interval["stopped_at"]) or interval["stopped_at"] < interval["started_at"])
                    or (interval["stopped_at"] is not None) != (owner in state["ceased_owners"])
                    or interval["started_at"] < state["started_at"]
                    or max(interval["started_at"], interval["stopped_at"] or 0) > timing["last_observed_at"]):
                raise ExecutionContractError("malformed execution owner interval")
        active = [v["started_at"] for v in timing["owners"].values() if v["stopped_at"] is None]
        if (bool(active) != (timing["active_since"] is not None)
                or active and not (state["started_at"] <= timing["active_since"] <= min(active))
                or timing["last_observed_at"] < state["started_at"]
                or timing["mode"] == "wall_clock_v1"
                and (timing["owners"] or self._archive.intervals or timing["active_seconds"] != 0 or active)):
            raise ExecutionContractError("inconsistent active execution timing")
        last = timing["last_observed_at"]
        worked = union([*self._archive.intervals, *(
            (v["started_at"], last if v["stopped_at"] is None else v["stopped_at"]) for v in timing["owners"].values())])
        if (worked and not state["started_at"] <= worked[0][0] <= worked[-1][1] <= last
                or not math.isclose(sum(stop - start for start, stop in worked), self._active_seconds(state, last),
                                    abs_tol=1e-4)):
            raise ExecutionContractError("active execution total disagrees with owner receipts")
        if timing["mode"] == "active_v2" and any(
                r["owner_id"] not in timing["owners"] for r in reservations.values()):
            raise ExecutionContractError("reservation has no active execution owner")
        known, _, _, _, _, _ = self._totals(state)
        if any(state[name] != known[name] for name in USAGE_COUNTERS):
            raise ExecutionContractError("budget counters disagree with settlement receipts")

    def _attempts_signature(self) -> Any:
        if self._run_root is None:
            return None
        attempts = self._run_root / BUDGET_DIRECTORY.parent / "attempts"
        try:
            astat = os.lstat(attempts)
        except OSError:
            return ("absent",)
        import stat as stat_mod
        if stat_mod.S_ISLNK(astat.st_mode):
            return ("symlink",)
        if not stat_mod.S_ISDIR(astat.st_mode):
            return ("non_dir",)
        # Fast path when no legacy imports exist and attempts/ dir itself was not modified:
        prev = self._cached_attempts_sig
        dir_key = (astat.st_dev, astat.st_ino, astat.st_mtime_ns)
        if (
            isinstance(prev, tuple)
            and len(prev) == 2
            and prev[0] == "empty_legacy"
            and prev[1] == dir_key
            and self._cached_state is not None
            and not self._cached_state["legacy_imports"]
        ):
            return prev
        items: list[tuple[Any, ...]] = []
        for entry in sorted(attempts.iterdir(), key=lambda p: p.name):
            if entry.name.startswith(".tmp-"):
                continue
            bdir = entry / "budget"
            if bdir.is_symlink():
                items.append((entry.name, "budget_symlink"))
                continue
            if not bdir.exists():
                continue
            if entry.is_symlink() or not entry.is_dir():
                items.append((entry.name, "invalid_entry"))
                continue
            for label, candidate in (
                ("ledger", bdir / "budget.json"),
                ("claim", entry / "claim.json"),
                ("status", entry / "status.json"),
            ):
                try:
                    cstat = os.lstat(candidate)
                except OSError:
                    items.append((entry.name, label, "missing"))
                else:
                    if stat_mod.S_ISLNK(cstat.st_mode):
                        items.append((entry.name, label, "symlink"))
                    else:
                        items.append((entry.name, label, cstat.st_dev, cstat.st_ino, cstat.st_mtime_ns, cstat.st_size))
        if not items:
            return ("empty_legacy", dir_key)
        return tuple(items)

    def _is_cache_current_unlocked(self, *, check_attempts: bool = True) -> bool:
        if self._cached_state is None or self._cached_stat is None:
            return False
        if self._state_stat_key() != self._cached_stat:
            return False
        if check_attempts and self._attempts_signature() != self._cached_attempts_sig:
            return False
        return True

    def _rebuild_caches_from_state_locked(self, state: dict[str, Any]) -> None:
        encoded: dict[str, str] = {}
        for rid, receipt in state["settlements"].items():
            encoded[rid] = (
                json.dumps(rid, ensure_ascii=False)
                + ":"
                + json.dumps(receipt, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
            )
        self._cached_state = state
        self._settlement_sums = self._settled_sums(state)
        self._encoded_settlements = encoded

    def _ensure_synced_with_disk_locked(self, locks: ExitStack) -> None:
        if self._is_cache_current_unlocked():
            return
        now = self.clock()
        if not _number(now):
            raise ExecutionContractError("invalid budget clock")
        needs_persist = False
        if self.state_path.exists():
            try:
                state = json.loads(
                    self.state_path.read_text(encoding="utf-8"),
                    object_pairs_hook=_unique_object,
                )
            except (ValueError, UnicodeError) as exc:
                raise ExecutionContractError("invalid job budget JSON") from exc
            self._validate_base(state)
            if state["schema"] == BUDGET_SCHEMA_V1 and "accounting_version" not in state:
                if set(state) != _LEGACY_FIELDS:
                    raise ExecutionContractError("malformed legacy job budget")
                self._initialize_accounting(state, legacy=True)
                needs_persist = True
            self._archive.sync(state.get("archive"))
            fresh = False
        else:
            state = {
                "schema": BUDGET_SCHEMA,
                "limits": self.limits.recorded(),
                "started_at": now,
                "team_packages": {lane.value: 0 for lane in Lane},
                **{name: 0 for name in USAGE_COUNTERS},
                "exhausted": None,
            }
            self._initialize_accounting(state, legacy=False)
            self._archive.sync(None)
            fresh = True
            needs_persist = True
        self._validate(state)
        if not fresh:
            now = self._clamp_system_clock(
                now, max(state["started_at"], state["timing"]["last_observed_at"])
            )
        now = self._import_attempts(state, now, fresh=fresh, locks=locks)
        self._validate(state)
        now = self._clamp_system_clock(now, state["timing"]["last_observed_at"])
        if now < state["timing"]["last_observed_at"]:
            raise ExecutionContractError("budget clock regressed")
        prev_exhausted = state["exhausted"]
        state["timing"]["last_observed_at"] = now
        self._update_exhaustion(state, now)
        if state["exhausted"] != prev_exhausted:
            needs_persist = True
        self._validate(state)
        self._rebuild_caches_from_state_locked(state)
        self._cached_attempts_sig = self._attempts_signature()
        if needs_persist:
            self._generation += 1
        else:
            self._cached_stat = self._state_stat_key()

    def _snapshot_for_serialize_locked(
        self,
    ) -> tuple[dict[str, Any], dict[str, str], dict[str, dict[str, Any]]]:
        state = self._cached_state
        assert state is not None
        timing = state["timing"]
        snap_base: dict[str, Any] = {
            "schema": state["schema"],
            "limits": state["limits"],
            "started_at": state["started_at"],
            "team_packages": dict(state["team_packages"]),
            **{name: state[name] for name in USAGE_COUNTERS},
            "exhausted": state["exhausted"],
            "accounting_version": state["accounting_version"],
            "direct_usage": dict(state["direct_usage"]),
            "direct_unknown": dict(state["direct_unknown"]),
            "historical_usage_complete": state["historical_usage_complete"],
            "reservations": dict(state["reservations"]),
            "settlements": {},
            "ceased_owners": dict(state["ceased_owners"]),
            "legacy_imports": state["legacy_imports"],
            "timing": {
                "mode": timing["mode"],
                "active_seconds": timing["active_seconds"],
                "active_since": timing["active_since"],
                "owners": {k: dict(v) for k, v in timing["owners"].items()},
                "last_observed_at": timing["last_observed_at"],
            },
            **({"archive": state["archive"]} if "archive" in state else {}),
        }
        encoded_copy = dict(self._encoded_settlements)
        missing = {k: v for k, v in state["settlements"].items() if k not in encoded_copy}
        return snap_base, encoded_copy, missing

    @staticmethod
    def _serialize_snapshot(
        snap_base: dict[str, Any],
        encoded_copy: dict[str, str],
        missing: dict[str, dict[str, Any]],
    ) -> tuple[bytes, dict[str, str]]:
        newly_encoded: dict[str, str] = {}
        for rid, receipt in missing.items():
            entry = (
                json.dumps(rid, ensure_ascii=False)
                + ":"
                + json.dumps(receipt, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
            )
            encoded_copy[rid] = entry
            newly_encoded[rid] = entry
        raw = json.dumps(snap_base, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        if encoded_copy:
            joined = ",".join(encoded_copy[k] for k in sorted(encoded_copy))
            raw = raw.replace('"settlements":{}', f'"settlements":{{{joined}}}', 1)
        return (raw + "\n").encode("utf-8"), newly_encoded

    def _seal_closed_rows_locked(self) -> None:
        state = self._cached_state
        assert state is not None
        if len(state["settlements"]) + len(state["ceased_owners"]) < ROWS_PER_PART:
            return
        owners = state["timing"]["owners"]
        state["archive"] = self._archive.seal(
            state["settlements"], state["ceased_owners"],
            {owner: interval for owner, interval in owners.items() if interval["stopped_at"] is not None})
        state["settlements"], state["ceased_owners"], self._encoded_settlements = {}, {}, {}
        state["timing"]["owners"] = {
            owner: interval for owner, interval in owners.items() if interval["stopped_at"] is None}

    def _drain_pending_writes_locked(self) -> None:
        while self._written_generation < self._generation:
            self._seal_closed_rows_locked()
            target_gen = self._generation
            snap_base, encoded_copy, missing = self._snapshot_for_serialize_locked()
            self._cond.release()
            try:
                payload, newly_encoded = self._serialize_snapshot(snap_base, encoded_copy, missing)
                new_stat = _publish_private_bytes(self.state_path, payload)
            except BaseException as exc:
                self._cond.acquire()
                self._flush_error = exc
                raise
            self._cond.acquire()
            if newly_encoded and self._cached_state is not None:
                for rid, enc in newly_encoded.items():
                    if rid in self._cached_state["settlements"]:
                        self._encoded_settlements[rid] = enc
            self._cached_stat = new_stat
            self._written_generation = target_gen
            self._cond.notify_all()

    def _compute_sticky_exhaustion(
        self, state: dict[str, Any], known: Mapping[str, int], now: float
    ) -> str | None:
        if state["exhausted"] is not None:
            return state["exhausted"]
        for counter, ceiling in _CEILINGS:
            if known[counter] >= self._ceiling(ceiling):
                return ceiling
        if (
            self.limits.budget_team_packages != "all"
            and sum(state["team_packages"].values()) >= self.limits.budget_team_packages
        ):
            return "budget_team_packages"
        return self._time_exhausted(state, now)

    def _apply_in_memory_locked(
        self,
        mutate: Callable[[dict[str, Any], dict[str, Any], float], tuple[Any, bool]],
    ) -> tuple[Any, dict[str, Any], float, bool]:
        state = self._cached_state
        assert state is not None
        sums = self._settlement_sums
        now = self.clock()
        if not _number(now):
            raise ExecutionContractError("invalid budget clock")
        now = self._clamp_system_clock(
            now, max(state["started_at"], state["timing"]["last_observed_at"])
        )
        if now < state["timing"]["last_observed_at"]:
            raise ExecutionContractError("budget clock regressed")
        result, mutated = mutate(state, sums, now)
        totals = self._totals_from_sums(state, sums)
        known = totals[0]
        new_exhausted = self._compute_sticky_exhaustion(state, known, now)
        exhausted_changed = new_exhausted != state["exhausted"]
        state["timing"]["last_observed_at"] = now
        if mutated or exhausted_changed:
            for name in USAGE_COUNTERS:
                state[name] = known[name]
            state["exhausted"] = new_exhausted
            self._generation += 1
            return result, state, now, True
        return result, state, now, False

    def _transact(
        self,
        mutate: Callable[[dict[str, Any], dict[str, Any], float], tuple[Any, bool]],
    ) -> tuple[Any, dict[str, Any], float]:
        with self._cond:
            while True:
                if self._flushing and self._cached_state is not None:
                    result, state, now, _changed = self._apply_in_memory_locked(mutate)
                    target_gen = self._generation
                    if target_gen > self._written_generation:
                        while self._written_generation < target_gen and self._flush_error is None:
                            self._cond.wait()
                        if self._flush_error is not None:
                            raise self._flush_error
                    return result, state, now
                if not self._acquiring_lock and not self._flushing:
                    self._acquiring_lock = True
                    break
                self._cond.wait()

        try:
            with _short_file_lock(self.lock_path, self.lock_timeout_seconds), ExitStack() as locks:
                with self._cond:
                    self._ensure_synced_with_disk_locked(locks)
                    self._flush_error = None
                    self._flushing = True
                    self._acquiring_lock = False
                    self._cond.notify_all()
                    try:
                        result, state, now, _changed = self._apply_in_memory_locked(mutate)
                    except BaseException:
                        try:
                            self._drain_pending_writes_locked()
                        finally:
                            self._flushing = False
                            self._cond.notify_all()
                        raise
                    try:
                        self._drain_pending_writes_locked()
                    finally:
                        self._flushing = False
                        self._cond.notify_all()
                    return result, state, now
        except BaseException as exc:
            with self._cond:
                if self._acquiring_lock or self._flushing:
                    self._flush_error = exc
                    self._acquiring_lock = False
                    self._flushing = False
                    self._cond.notify_all()
            raise

    def _ceiling(self, name: str) -> float:
        """The job ceiling ``name``; ``"all"`` follows the queued work and never ends it."""
        limit = getattr(self.limits, name)
        return math.inf if limit == ALL else limit

    def _unknown_charges(self, state: Mapping[str, Any], name: str) -> bool:
        """Whether charges of unknown size count against a token ceiling, which then can't be kept any more."""
        return bool(state["direct_unknown"][name]) and self._ceiling(f"max_{name}") != math.inf

    def _totals_from_sums(
        self, state: dict[str, Any], sums: Mapping[str, Any]
    ) -> tuple[dict[str, int], ...]:
        known = dict(state["direct_usage"])
        for imported in state["legacy_imports"].values():
            for name in USAGE_COUNTERS:
                known[name] += imported["ledger"][name]
        known["model_turns"] += sums["turns"]
        for name in _TOKENS:
            known[name] += sums["known"][name]
        unknown = {name: state["direct_unknown"][name] + sums["unknown"][name] for name in _TOKENS}
        reserved = {"model_turns": len(state["reservations"]), "input_tokens": 0, "output_tokens": 0}
        for reservation in state["reservations"].values():
            if not reservation["replay"]:
                for name in _TOKENS[:2]:
                    reserved[name] += reservation[name]
        liability = {
            name: (int(self._ceiling(f"max_{name}")) if self._unknown_charges(state, name) else 0)
            + sums["liability"][name]
            for name in _TOKENS[:2]
        }
        replayed = {"model_turns": sums["replayed_turns"], **dict(sums["replayed"])}
        replay_unknown = dict(sums["replay_unknown"])
        return known, unknown, reserved, liability, replayed, replay_unknown

    def _settled_sums(self, state: dict[str, Any]) -> dict[str, Any]:
        sums = copy.deepcopy(self._archive.sums)
        for receipt in state["settlements"].values():
            accumulate_settlement(sums, receipt)
        return sums

    def _totals(self, state: dict[str, Any]) -> tuple[dict[str, int], ...]:
        return self._totals_from_sums(state, self._settled_sums(state))

    @staticmethod
    def _active_seconds(state: dict[str, Any], now: float) -> float:
        timing = state["timing"]
        return timing["active_seconds"] + (
            now - timing["active_since"] if timing["active_since"] is not None else 0)

    def _elapsed(self, state: dict[str, Any], now: float) -> float:
        return (self._active_seconds(state, now) if state["timing"]["mode"] == "active_v2"
                else now - state["started_at"])

    def _time_exhausted(self, state: dict[str, Any], now: float) -> str | None:
        """The total limit when one is set, or the limit on the time in which nothing finished."""
        if self.limits.timeout_seconds and self._elapsed(state, now) >= self.limits.timeout_seconds:
            return "timeout_seconds"
        if self._stall is not None and self._stall.expired():
            return "stage_stall_seconds"
        return None

    def remaining_seconds(self) -> float:
        """What is left of the total time; infinite without a total limit."""
        if not self.limits.timeout_seconds:
            return math.inf
        return self.limits.timeout_seconds - (self.clock() - self.snapshot().started_at)

    def _update_exhaustion(self, state: dict[str, Any], now: float) -> None:
        if state["exhausted"] is not None:
            return
        for counter, ceiling in _CEILINGS:
            if state[counter] >= self._ceiling(ceiling):
                state["exhausted"] = ceiling
                return
        if (self.limits.budget_team_packages != "all" and
                sum(state["team_packages"].values()) >= self.limits.budget_team_packages):
            state["exhausted"] = "budget_team_packages"
        else:
            state["exhausted"] = self._time_exhausted(state, now)

    def _usage_exhaustion_from_totals(
        self, state: dict[str, Any], totals: tuple[dict[str, int], ...], now: float
    ) -> str | None:
        known, _, reserved, liability, _, _ = totals
        for counter, ceiling in _CEILINGS:
            if known[counter] + reserved.get(counter, 0) + liability.get(counter, 0) >= self._ceiling(ceiling):
                return ceiling
        return self._time_exhausted(state, now)

    def _usage_exhaustion(self, state: dict[str, Any], now: float) -> str | None:
        return self._usage_exhaustion_from_totals(state, self._totals(state), now)

    def _exhaustion(self, state: dict[str, Any], now: float) -> str | None:
        return state["exhausted"] or self._usage_exhaustion(state, now)

    def reserve(self, lane: Lane | str) -> bool:
        """Count one team-package launch for ``lane``; False (launch nothing) when exhausted."""
        selected = Lane(lane)

        def mutate(state: dict[str, Any], sums: dict[str, Any], now: float) -> tuple[bool, bool]:
            totals = self._totals_from_sums(state, sums)
            exhausted = self._compute_sticky_exhaustion(state, totals[0], now) or self._usage_exhaustion_from_totals(
                state, totals, now
            )
            if exhausted is not None:
                return False, False
            state["team_packages"][selected.value] += 1
            return True, True

        admitted = self._transact(mutate)[0]
        if admitted:
            with self._launch_lock:
                self._launches[selected] += 1
        return admitted

    def take_back_launches(self, lane: Lane | str) -> None:
        """Give back the launches this ledger object counted for ``lane``, whose step failed and starts over.

        Without it the second try finds its own packages already counted and has no answer to pay for left.
        Call it only when no team of the lane is running any more. Spent calls and tokens stay counted.
        """
        selected = Lane(lane)
        with self._launch_lock:
            launched, self._launches[selected] = self._launches[selected], 0
        if not launched:
            return

        def mutate(state: dict[str, Any], sums: dict[str, Any], now: float) -> tuple[None, bool]:
            del sums, now
            state["team_packages"][selected.value] -= launched
            if state["exhausted"] == "budget_team_packages":
                state["exhausted"] = None
            return None, True

        self._transact(mutate)

    def can_launch(self) -> bool:
        """Whether a new team may start; checked before every team launch."""
        return self.snapshot().exhausted is None

    def usage_exhausted(self) -> str | None:
        """The first usage/admission or timing ceiling, ignoring ``budget_team_packages``.

        A team already launched keeps launching its own cells after the team-package ceiling is
        reached; any turn, token, query, or wall-clock ceiling stops new cell launches.
        """
        state, totals, now = self._read_for_admission()
        return self._usage_exhaustion_from_totals(state, totals, now)

    def cell_launch_allowed(self) -> bool:
        """Whether a new cell inside a launched team may start; checked before every cell launch."""
        return self.usage_exhausted() is None

    def _state_stat_key(self) -> tuple[int, int, int, int] | None:
        try:
            stat = self.state_path.stat()
        except OSError:
            return None
        return (stat.st_dev, stat.st_ino, stat.st_mtime_ns, stat.st_size)

    def _read_for_admission(self, *, check_attempts: bool = False) -> tuple[dict[str, Any], tuple[dict[str, int], ...], float]:
        with self._cond:
            if self._flushing and self._cached_state is not None:
                state = self._cached_state
                now = self.clock()
                if not _number(now):
                    raise ExecutionContractError("invalid budget clock")
                now = self._clamp_system_clock(
                    now, max(state["started_at"], state["timing"]["last_observed_at"])
                )
                if now < state["timing"]["last_observed_at"]:
                    raise ExecutionContractError("budget clock regressed")
                return state, self._totals_from_sums(state, self._settlement_sums), now
            if not self._acquiring_lock and self._is_cache_current_unlocked(check_attempts=check_attempts):
                state = self._cached_state
                assert state is not None
                now = self.clock()
                if not _number(now):
                    raise ExecutionContractError("invalid budget clock")
                now = self._clamp_system_clock(
                    now, max(state["started_at"], state["timing"]["last_observed_at"])
                )
                if now < state["timing"]["last_observed_at"]:
                    raise ExecutionContractError("budget clock regressed")
                state["timing"]["last_observed_at"] = now
                return state, self._totals_from_sums(state, self._settlement_sums), now

        with _short_file_lock(self.lock_path, self.lock_timeout_seconds), ExitStack() as locks:
            with self._cond:
                if not self.state_path.exists():
                    raise ExecutionContractError("missing job budget state")
                self._ensure_synced_with_disk_locked(locks)
                if self._written_generation < self._generation:
                    self._drain_pending_writes_locked()
                state = self._cached_state
                assert state is not None
                now = state["timing"]["last_observed_at"]
                return state, self._totals_from_sums(state, self._settlement_sums), now

    def exhaustion_reason_for(self, *, input_tokens: int = 0, output_tokens: int = 0,
                              replay: bool = False, include_team_packages: bool = False) -> str | None:
        """Read-only check returning the first ceiling blocking one call reservation, or ``None``."""
        if (token_count(input_tokens) is None or token_count(output_tokens) is None
                or type(replay) is not bool or type(include_team_packages) is not bool):
            raise ExecutionContractError("invalid call reservation")
        state, totals, now = self._read_for_admission()
        known, _, reserved, liability, _, _ = totals
        requested = {
            "model_turns": 1,
            "input_tokens": 0 if replay else input_tokens,
            "output_tokens": 0 if replay else output_tokens,
            "retrieval_queries": 0,
        }
        for counter, ceiling in _CEILINGS:
            limit = self._ceiling(ceiling)
            if known[counter] >= limit or (
                known[counter] + reserved.get(counter, 0) + liability.get(counter, 0) + requested[counter] > limit
            ):
                return ceiling
            if not replay and counter in _TOKENS[:2] and self._unknown_charges(state, counter):
                return ceiling
        if include_team_packages and (
            self.limits.budget_team_packages != "all"
            and sum(state["team_packages"].values()) >= self.limits.budget_team_packages
        ):
            return "budget_team_packages"
        exhausted = self._time_exhausted(state, now)
        if exhausted is not None:
            return exhausted
        if include_team_packages and state["exhausted"] is not None:
            return str(state["exhausted"])
        if not include_team_packages and state["exhausted"] is not None and state["exhausted"] != "budget_team_packages":
            return str(state["exhausted"])
        return None

    def can_reserve_call(self, *, input_tokens: int = 0, output_tokens: int = 0,
                         replay: bool = False, include_team_packages: bool = False) -> bool:
        """Non-mutating check whether ``reserve_call`` can admit a turn with the given token bounds."""
        return self.exhaustion_reason_for(
            input_tokens=input_tokens,
            output_tokens=output_tokens,
            replay=replay,
            include_team_packages=include_team_packages,
        ) is None

    def can_afford_turn(self, *, max_input_tokens: int = 0, max_output_tokens: int = 0,
                        replay: bool = False, include_team_packages: bool = False) -> bool:
        """Non-mutating check whether ``reserve_call`` can afford a profile's turn bounds."""
        return self.can_reserve_call(
            input_tokens=max_input_tokens,
            output_tokens=max_output_tokens,
            replay=replay,
            include_team_packages=include_team_packages,
        )

    def charge(self, *, model_turns: int = 0, input_tokens: int | None = None, output_tokens: int | None = None,
               retrieval_queries: int = 0) -> str | None:
        """Legacy direct reporting; not a replacement for reserving/settling model calls.

        Omitting usage for positive model_turns records unknown totals. Without a reservation
        there is no trustworthy missing-usage estimate, so admission fails closed at that token
        ceiling. Explicit integer zero is known zero. Charges always retain actual overruns.
        """
        usage = {"model_turns": model_turns, "input_tokens": input_tokens, "output_tokens": output_tokens,
                 "retrieval_queries": retrieval_queries}
        if (any(type(usage[name]) is not int or usage[name] < 0 for name in ("model_turns", "retrieval_queries"))
                or any(usage[name] is not None and token_count(usage[name]) is None for name in _TOKENS[:2])):
            raise ValueError("budget charges must be non-negative integers")

        if model_turns or retrieval_queries:
            work_finished()

        def mutate(state: dict[str, Any], sums: dict[str, Any], now: float) -> tuple[None, bool]:
            del sums, now
            changed = False
            for name, value in usage.items():
                if value is not None and value != 0:
                    state["direct_usage"][name] += value
                    changed = True
            if model_turns:
                for name in _TOKENS:
                    if usage.get(name) is None:
                        state["direct_unknown"][name] += model_turns
                        changed = True
            return None, changed

        _, state, now = self._transact(mutate)
        with self._cond:
            totals = self._totals_from_sums(state, self._settlement_sums)
            return state["exhausted"] or self._usage_exhaustion_from_totals(state, totals, now)

    def reserve_call(self, *, owner_id: str, input_tokens: int, output_tokens: int,
                     replay: bool = False) -> str | None:
        """Reserve one turn and token maxima, or return None without consuming anything.

        Replays still consume the execution-turn allowance, but reserve no billable tokens.
        In active mode, owner_id must be an active immutable attempt ID. A live reservation
        is not spend. Call settle_call exactly once logically, including on BaseException.
        """
        _identity(owner_id, "owner_id")
        if token_count(input_tokens) is None or token_count(output_tokens) is None or type(replay) is not bool:
            raise ExecutionContractError("invalid call reservation")
        candidate_id = uuid4().hex
        reservation_doc = {
            "owner_id": owner_id,
            "input_tokens": input_tokens,
            "output_tokens": output_tokens,
            "replay": replay,
        }

        def mutate(state: dict[str, Any], sums: dict[str, Any], now: float) -> tuple[str | None, bool]:
            if self._ceased(state, owner_id):
                raise ExecutionContractError("ceased budget owner cannot dispatch")
            if state["timing"]["mode"] == "active_v2" and owner_id not in state["timing"]["owners"]:
                raise ExecutionContractError("call owner has no active execution")
            known, _, reserved, liability, _, _ = self._totals_from_sums(state, sums)
            if not replay and any(self._unknown_charges(state, name) for name in _TOKENS[:2]):
                return None, False
            if self._time_exhausted(state, now) is not None:
                return None, False
            requested = {"model_turns": 1, "input_tokens": 0 if replay else input_tokens,
                         "output_tokens": 0 if replay else output_tokens, "retrieval_queries": 0}
            for counter, ceiling in _CEILINGS:
                limit = self._ceiling(ceiling)
                if known[counter] >= limit or (
                        known[counter] + reserved.get(counter, 0) + liability.get(counter, 0)
                        + requested[counter] > limit):
                    return None, False
            if candidate_id in state["reservations"] or candidate_id in state["settlements"]:
                raise ExecutionContractError("call reservation identity collision")
            state["reservations"][candidate_id] = reservation_doc
            return candidate_id, True

        return self._transact(mutate)[0]

    @staticmethod
    def _reported_usage(usage: Usage | None, *, replay: bool, dispatched: bool) -> dict[str, Any]:
        if usage is not None and not isinstance(usage, Usage):
            raise ExecutionContractError("settlement requires Usage or None")
        if not dispatched and usage is not None:
            raise ExecutionContractError("undispatched call cannot report provider usage")
        if usage is None:
            usage = Usage(source="replay" if replay else "provider",
                          unavailable_reason="no_provider_response" if dispatched else "not_dispatched")
        if usage.source not in ("provider", "replay") or replay and usage.source != "replay":
            raise ExecutionContractError("inconsistent settlement usage source")
        if usage.unavailable_reason is not None and not isinstance(usage.unavailable_reason, str):
            raise ExecutionContractError("invalid usage unavailable reason")
        normalized = {name: token_count(getattr(usage, name)) for name in _TOKENS}
        invalid = any(getattr(usage, name) is not None and normalized[name] is None for name in _TOKENS)
        reason = ("invalid_provider_usage" if invalid else usage.unavailable_reason
                  or ("provider_usage_missing" if any(normalized[name] is None for name in _TOKENS[:2]) else None))
        return {**normalized, "source": usage.source, "unavailable_reason": reason}

    def settle_call(self, reservation_id: str, *, usage: Usage | None = None,
                    dispatched: bool = True) -> str | None:
        """Release a reservation and append a receipt, preserving every known reported token.

        ``dispatched=False`` asserts the transport was never invoked; only then can a failed or
        cancelled call release all liability. After possible dispatch, missing dimensions retain
        their reserved maxima as liabilities, not actual usage. Identical retries are no-ops;
        conflicting retries/unknown IDs are contract errors, never duplicate charges.
        """
        _identity(reservation_id, "reservation_id")
        if type(dispatched) is not bool:
            raise ExecutionContractError("dispatched must be boolean")
        if isinstance(usage, Usage) and usage.unavailable_reason != "no_provider_response":
            work_finished()

        def mutate(state: dict[str, Any], sums: dict[str, Any], now: float) -> tuple[None, bool]:
            del now
            existing = state["settlements"].get(reservation_id)
            if existing is None and reservation_id not in state["reservations"]:
                existing = self._archive.settlement(reservation_id)
            reservation = existing["reservation"] if existing else state["reservations"].get(reservation_id)
            if reservation is None:
                raise ExecutionContractError("unknown call reservation")
            reported = self._reported_usage(usage, replay=reservation["replay"], dispatched=dispatched)
            if existing:
                if existing["usage"] != reported or existing["dispatched"] != dispatched:
                    raise ExecutionContractError("conflicting call settlement")
                return None, False
            receipt = {
                "reservation": reservation, "usage": reported, "dispatched": dispatched,
                "cessation_evidence": None}
            state["settlements"][reservation_id] = receipt
            del state["reservations"][reservation_id]
            accumulate_settlement(sums, receipt)
            return None, True

        _, state, now = self._transact(mutate)
        with self._cond:
            totals = self._totals_from_sums(state, self._settlement_sums)
            return state["exhausted"] or self._usage_exhaustion_from_totals(state, totals, now)

    def resume_execution(self, owner_id: str) -> None:
        """Start/join active-v2 union time using a new immutable run/attempt owner identity."""
        _identity(owner_id, "owner_id")

        def mutate(state: dict[str, Any], sums: dict[str, Any], now: float) -> tuple[None, bool]:
            del sums
            timing = state["timing"]
            if timing["mode"] != "active_v2":
                raise ExecutionContractError("wall-clock budgets cannot opt into active timing")
            if self._ceased(state, owner_id):
                raise ExecutionContractError("ceased execution requires a new immutable owner_id")
            if owner_id in timing["owners"]:
                return None, False
            if timing["active_since"] is None:
                timing["active_since"] = now
            timing["owners"][owner_id] = {"started_at": now, "stopped_at": None}
            return None, True

        self._transact(mutate)

    @staticmethod
    def _close_execution(state: dict[str, Any], owner_id: str, now: float) -> None:
        timing = state["timing"]
        interval = timing["owners"].get(owner_id)
        if interval is not None and interval["stopped_at"] is None:
            interval["stopped_at"] = now
            if not any(v["stopped_at"] is None for v in timing["owners"].values()):
                timing["active_seconds"] += now - timing["active_since"]
                timing["active_since"] = None

    def pause_execution(self, owner_id: str, *, cessation_evidence: str) -> None:
        """Close one stopped owner; callers must settle its dispatches before pausing.

        Evidence identifies a run-owned cessation receipt, not an age/liveness guess. Repeated
        closure with identical evidence is idempotent. Other owners keep the union clock running.
        """
        _identity(owner_id, "owner_id")
        _identity(cessation_evidence, "cessation_evidence")

        def mutate(state: dict[str, Any], sums: dict[str, Any], now: float) -> tuple[None, bool]:
            del sums
            if state["timing"]["mode"] != "active_v2":
                raise ExecutionContractError("wall-clock budgets cannot pause")
            existing = state["ceased_owners"].get(owner_id) or self._archive.closure(owner_id)
            if existing is None and owner_id not in state["timing"]["owners"]:
                raise ExecutionContractError("unknown execution owner")
            if any(r["owner_id"] == owner_id for r in state["reservations"].values()):
                raise ExecutionContractError("settle or reconcile live reservations before pausing")
            if existing:
                if existing["evidence"] != cessation_evidence:
                    raise ExecutionContractError("conflicting owner cessation evidence")
                return None, False
            state["ceased_owners"][owner_id] = {"evidence": cessation_evidence, "dispatched": None}
            self._close_execution(state, owner_id, now)
            return None, True

        self._transact(mutate)

    def reconcile_owner(self, owner_id: str, *, cessation_evidence: str,
                        dispatched: bool = True) -> tuple[str, ...]:
        """Close a positively stopped owner, atomically settling its abandoned reservations.

        Default: all remaining calls may have dispatched, so keep turn spend and unknown token
        liabilities. ``dispatched=False`` requires positive evidence that *none* dispatched.
        No timestamp can reclaim an owner. Active time is charged until this observation.
        Returns the same reconciled IDs on an identical retry; never rewrites earlier receipts.
        """
        _identity(owner_id, "owner_id")
        _identity(cessation_evidence, "cessation_evidence")
        if type(dispatched) is not bool:
            raise ExecutionContractError("dispatched must be boolean")

        def settled_by_owner(state: dict[str, Any]) -> Iterator[tuple[str, dict[str, Any]]]:
            yield from ((key, receipt) for key, receipt in state["settlements"].items()
                        if receipt["reservation"]["owner_id"] == owner_id)
            yield from self._archive.settled_by(owner_id)

        def mutate(state: dict[str, Any], sums: dict[str, Any], now: float) -> tuple[tuple[str, ...], bool]:
            closure = {"evidence": cessation_evidence, "dispatched": dispatched}
            existing = state["ceased_owners"].get(owner_id) or self._archive.closure(owner_id)
            if existing:
                if existing != closure:
                    raise ExecutionContractError("conflicting owner reconciliation")
                return tuple(sorted(key for key, receipt in settled_by_owner(state)
                                    if receipt["cessation_evidence"] == cessation_evidence)), False
            selected = sorted(key for key, r in state["reservations"].items() if r["owner_id"] == owner_id)
            if (not selected and owner_id not in state["timing"]["owners"]
                    and next(settled_by_owner(state), None) is None):
                raise ExecutionContractError("unknown budget owner")
            state["ceased_owners"][owner_id] = closure
            for identifier in selected:
                reservation = state["reservations"].pop(identifier)
                receipt = {
                    "reservation": reservation, "dispatched": dispatched,
                    "usage": self._reported_usage(None, replay=reservation["replay"], dispatched=dispatched),
                    "cessation_evidence": cessation_evidence}
                state["settlements"][identifier] = receipt
                accumulate_settlement(sums, receipt)
            self._close_execution(state, owner_id, now)
            return tuple(selected), True

        return self._transact(mutate)[0]

    def snapshot(self) -> BudgetSnapshot:
        state, totals, now = self._read_for_admission(check_attempts=True)
        with self._cond:
            known, unknown, reserved, liability, replayed, replay_unknown = totals
            sticky = self._compute_sticky_exhaustion(state, known, now)
            exhausted = sticky or self._usage_exhaustion_from_totals(state, totals, now)
            team_packages = dict(state["team_packages"])
            counters = {name: known[name] for name in USAGE_COUNTERS}
            started_at = state["started_at"]
            timing_mode = state["timing"]["mode"]
            elapsed_seconds = self._elapsed(state, now)
            active_execution_seconds = self._active_seconds(state, now)
            active_owners = tuple(sorted(k for k, v in state["timing"]["owners"].items()
                                         if v["stopped_at"] is None))
            historical_complete = state["historical_usage_complete"]
            has_billable_res = any(not r["replay"] for r in state["reservations"].values())
            live_res = len(state["reservations"])
            imported = {path: value["ledger_sha256"]
                        for path, value in state["legacy_imports"].items()}
        return BudgetSnapshot(team_packages=team_packages,
                              **counters,
                              started_at=started_at, exhausted=exhausted,
                              timing_mode=timing_mode, elapsed_seconds=elapsed_seconds,
                              active_execution_seconds=active_execution_seconds,
                              active_owners=active_owners,
                              cache_tokens=known["cache_tokens"],
                              **{f"actual_{name}": known[name] if not unknown[name]
                                 and historical_complete
                                 and not has_billable_res
                                 else None for name in _TOKENS},
                              unknown_usage=unknown, historical_usage_complete=historical_complete,
                              historical_usage_quality=("versioned" if historical_complete
                                                        else "legacy_unverified"),
                              **{f"reserved_{name}": value for name, value in reserved.items()},
                              **{f"liability_{name}": value for name, value in liability.items()},
                              **{f"replayed_{name}": value for name, value in replayed.items()},
                              replayed_unknown_usage=replay_unknown,
                              live_reservations=live_res,
                              imported_ledgers=imported)

    def team_packages(self) -> dict[Lane, int]:
        """Per-lane launched team-packages, the consumed counts for ``FairShareScheduler.next``."""
        counts = self.snapshot().team_packages
        return {lane: int(counts[lane.value]) for lane in Lane}

    def not_launched(self, queued: Iterable[str]) -> list[tuple[str, str]]:
        """``(subject_id, reason)`` for every still-queued item, in the given canonical order.

        Each becomes a ``not_launched`` cell with a ``budget_gap``; the caller mints the gap ids.
        """
        exhausted = self.snapshot().exhausted
        if exhausted is None:
            raise ValueError("job budget is not exhausted; queued work must still be launched")
        reason = f"not launched: job budget exhausted ({exhausted})"
        return [(str(subject_id), reason) for subject_id in queued]
