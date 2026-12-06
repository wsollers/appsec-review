"""Composable job execution runtime over immutable attempt directories."""

from .artifacts import Artifact, GapStreamWriter, ResolvedInput
from .contracts import DispatchClass, TargetAccess
from .graph import GraphRunner
from .job import Job, JobContext, JobHandler, JobValidator
from .plan import ExecutionPlan, PlanNode, plan_jobs
from .registry import JobRegistry, builtin_jobs, builtin_registry
from .repair import prepare_topological_restart, transitive_descendants
from .resume import ResumeDecision, ResumePlanner
from .runner import JobRunner
from .selection import active_job_ids, job_is_enabled, resolved_job_is_enabled
from .units import Unit, UnitContext, UnitExecutor, UnitHandler, UnitValidator

__all__ = [
    "Artifact",
    "DispatchClass",
    "ExecutionPlan",
    "GapStreamWriter",
    "GraphRunner",
    "Job",
    "JobContext",
    "JobHandler",
    "JobRunner",
    "JobValidator",
    "PlanNode",
    "ResolvedInput",
    "ResumeDecision",
    "ResumePlanner",
    "TargetAccess",
    "Unit",
    "UnitContext",
    "UnitExecutor",
    "UnitHandler",
    "UnitValidator",
    "active_job_ids",
    "job_is_enabled",
    "plan_jobs",
    "prepare_topological_restart",
    "resolved_job_is_enabled",
    "transitive_descendants",
]
