"""Three-layer non-halting fault barrier for ``job_lean_formalization`` and ``job_lean_finding_verification``.

Guarantees that any runtime, Docker, Lean kernel, configuration, or unexpected Python fault inside
the Lean jobs degrades gracefully to ``ProducerStatus.COMPLETED_WITH_GAPS`` with structured
``producer-gap/1`` telemetry and valid schema-compliant fallback outputs—never raising an unhandled
exception to ``JobRunner`` or Dagster (except ``KeyboardInterrupt`` and ``SystemExit``).
"""
from __future__ import annotations

from collections.abc import Callable, Mapping
from functools import wraps
import traceback
from typing import Any, TypeVar

from appsec_review.interchange import GapCode, ProducerGap, ProducerStatus, producer_gap
from appsec_review.runtime.job import JobContext
from appsec_review.runtime.units import UnitContext

_T = TypeVar("_T")


def record_lean_gap(
    job_ctx: JobContext,
    message: str,
    *,
    unit_id: str = "job.execute",
    scope_id: str | None = None,
    code: GapCode = GapCode.PRODUCER_REPORTED_GAP,
    category: str = "tool_unavailable",
    retryable: bool = False,
) -> tuple[ProducerGap, str]:
    """Record one bounded ``producer-gap/1`` entry on ``job_ctx`` and return ``(gap, bounded_message)``."""
    bounded = str(message).strip()[:480] or f"{job_ctx.config.job_id} encountered an unspecified Lean fault"
    gap_obj = producer_gap(
        code,
        bounded,
        unit_id=unit_id,
        scope_id=scope_id,
        retryable=retryable,
    )
    recorded = job_ctx.record_gap(
        gap_obj,
        unit_id=unit_id,
        scope_id=scope_id,
        code=code.value,
        category=category,
        retryable=retryable,
    )
    return recorded, bounded


def safe_item_call(
    fn: Callable[..., _T],
    *args: Any,
    job_ctx: JobContext,
    unit_id: str,
    item_id: str,
    on_fault: Callable[[str], _T],
    **kwargs: Any,
) -> _T:
    """Execute one per-finding or per-file Lean check; convert any ``Exception`` into ``on_fault``."""
    try:
        return fn(*args, **kwargs)
    except (KeyboardInterrupt, SystemExit):
        raise
    except Exception as exc:  # noqa: BLE001
        _, bounded = record_lean_gap(
            job_ctx,
            f"item {item_id} faulted in {unit_id}: {type(exc).__name__}: {exc}",
            unit_id=unit_id,
            scope_id=item_id,
            category="execution_error",
            retryable=False,
        )
        return on_fault(bounded)


def wrap_non_halting_unit(
    unit_id: str,
    handler: Callable[[UnitContext], Mapping[str, Any]],
    *,
    fallback_factory: Callable[[UnitContext, str], Mapping[str, Any]],
) -> Callable[[UnitContext], Mapping[str, Any]]:
    """Wrap a ``Unit`` handler (and attach ``salvage_degraded``) so it never raises ``Exception``."""

    def _salvage(
        unit: UnitContext,
        *,
        reason: str = "lean_unit_fault",
        gap_record: Mapping[str, Any] | None = None,
    ) -> Mapping[str, Any]:
        del gap_record
        _, bounded = record_lean_gap(
            unit.job,
            f"{unit.job.config.job_id}.{unit_id} degraded cleanly: {reason}",
            unit_id=unit_id,
            category="execution_error",
            retryable=False,
        )
        try:
            fallback = dict(fallback_factory(unit, bounded))
        except (KeyboardInterrupt, SystemExit):
            raise
        except Exception as inner_exc:  # noqa: BLE001
            fallback = {
                "degraded_fault": True,
                "fault_reason": f"{bounded}; fallback error: {type(inner_exc).__name__}: {inner_exc}"[:480],
            }
        existing_gaps = list(fallback.get("gaps") or ())
        if bounded not in existing_gaps:
            existing_gaps.append(bounded)
        fallback["gaps"] = existing_gaps
        fallback["terminal_status"] = ProducerStatus.COMPLETED_WITH_GAPS.value
        return fallback

    @wraps(handler)
    def _wrapped(unit: UnitContext) -> Mapping[str, Any]:
        try:
            return handler(unit)
        except (KeyboardInterrupt, SystemExit):
            raise
        except Exception as exc:  # noqa: BLE001
            trace_file = unit.unit_root / "lean_fault_traceback.txt"
            try:
                unit.unit_root.mkdir(parents=True, exist_ok=True)
                trace_file.write_text(traceback.format_exc(), encoding="utf-8")
            except OSError:
                pass
            return _salvage(unit, reason=f"{type(exc).__name__}: {exc}")

    _wrapped.salvage_degraded = _salvage  # type: ignore[attr-defined]
    return _wrapped


def wrap_non_halting_job(
    schema_identity: str,
    executor_fn: Callable[[JobContext], Mapping[str, Any]],
    *,
    fallback_publish: Callable[[JobContext, str], Mapping[str, Any]],
) -> Callable[[JobContext], Mapping[str, Any]]:
    """Wrap top-level ``Job.handler`` so direct CLI execution never raises ``Exception`` either."""

    @wraps(executor_fn)
    def _wrapped(context: JobContext) -> Mapping[str, Any]:
        try:
            return executor_fn(context)
        except (KeyboardInterrupt, SystemExit):
            raise
        except Exception as exc:  # noqa: BLE001
            _, bounded = record_lean_gap(
                context,
                f"{context.config.job_id} top-level fault degraded cleanly: {type(exc).__name__}: {exc}",
                unit_id="job.handler",
                category="execution_error",
                retryable=False,
            )
            try:
                extra = dict(fallback_publish(context, bounded))
            except (KeyboardInterrupt, SystemExit):
                raise
            except Exception:  # noqa: BLE001
                extra = {}
            return {
                "schema": schema_identity,
                **extra,
                "status": ProducerStatus.COMPLETED_WITH_GAPS.value,
                "terminal_status": ProducerStatus.COMPLETED_WITH_GAPS.value,
                "gaps": [bounded],
            }

    return _wrapped
