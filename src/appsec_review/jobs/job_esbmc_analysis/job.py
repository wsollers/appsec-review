"""Finding-seeded ESBMC evidence; the CBMC job with another engine, settings and artifacts."""

from collections.abc import Callable
from typing import Any

from appsec_review.config.esbmc import EsbmcSettings
from appsec_review.interchange import ResultSelector
from appsec_review.jobs.artifacts import (
    ESBMC_COVERAGE, ESBMC_PLAN, ESBMC_RAW, ESBMC_RESULTS, ESBMC_SUMMARY,
)
from appsec_review.jobs.job_cbmc_analysis.job import CONSUMES, Checker, build_job as _build_job
from appsec_review.jobs.job_esbmc_analysis.analysis import EsbmcAnalysis
from appsec_review.jobs.job_esbmc_analysis.protocol import FRONTEND, IMPLEMENTATION
from appsec_review.runtime import Job

JOB_ID = "job_esbmc_analysis"

ESBMC = Checker(
    job_id=JOB_ID, label="ESBMC", key="esbmc", tool_id=EsbmcSettings().tool_id, implementation=IMPLEMENTATION,
    settings=EsbmcSettings, engine=EsbmcAnalysis, frontend=FRONTEND, selector=lambda: ResultSelector("document"),
    plan=ESBMC_PLAN, results=ESBMC_RESULTS, coverage=ESBMC_COVERAGE, summary=ESBMC_SUMMARY, raw=ESBMC_RAW)

PRODUCES = ESBMC.produces


def build_job(*, executor_factory: Callable[..., Any] | None = None) -> Job:
    return _build_job(executor_factory=executor_factory, checker=ESBMC)
