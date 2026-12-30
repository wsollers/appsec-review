"""Structured execution events."""

from .events import EventLog, PipelineLog, sync_all
from .funnel import (
    COST_BASIS as FUNNEL_COST_BASIS,
    DEFAULT_MODEL_RATES_USD_PER_MILLION,
    FUNNEL_STAGE_ORDER,
    RATE_CARD_VERSION as FUNNEL_RATE_CARD_VERSION,
    SCHEMA as EFFECTIVENESS_FUNNEL_SCHEMA,
    compute_critical_path,
    compute_report_funnel,
    compute_run_funnel,
    estimate_model_costs,
    model_call_usd,
    render_funnel_markdown_section,
)
from .telemetry import (
    FindingLifecycle, aggregate_run_metrics, discard_run_metrics, emit_model_event, validate_event, write_run_metrics,
)

__all__ = [
    "DEFAULT_MODEL_RATES_USD_PER_MILLION",
    "EFFECTIVENESS_FUNNEL_SCHEMA",
    "EventLog",
    "FUNNEL_COST_BASIS",
    "FUNNEL_RATE_CARD_VERSION",
    "FUNNEL_STAGE_ORDER",
    "FindingLifecycle",
    "PipelineLog",
    "aggregate_run_metrics",
    "compute_critical_path",
    "compute_report_funnel",
    "compute_run_funnel",
    "discard_run_metrics",
    "emit_model_event",
    "estimate_model_costs",
    "model_call_usd",
    "render_funnel_markdown_section",
    "sync_all",
    "validate_event",
    "write_run_metrics",
]
