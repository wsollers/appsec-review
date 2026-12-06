"""C/C++ build and deep compiled-analysis job."""

from appsec_review.jobs.artifacts import (
    CLANG_AST,
    CPP_BINARY_SYMBOLS,
    CPP_BLOCKED_BRANCHES,
    CPP_BUILD_GRAPH,
    CPP_CASE_MATERIAL,
    CPP_PLAN_AND_SUMMARY,
    INFER_OBSERVATIONS,
    LLVM_IR,
)

from .job import CONSUMES, PRODUCES, PROJECT_TASKS, build_job

__all__ = [
    "CLANG_AST",
    "CONSUMES",
    "CPP_BINARY_SYMBOLS",
    "CPP_BLOCKED_BRANCHES",
    "CPP_BUILD_GRAPH",
    "CPP_CASE_MATERIAL",
    "CPP_PLAN_AND_SUMMARY",
    "INFER_OBSERVATIONS",
    "LLVM_IR",
    "PRODUCES",
    "PROJECT_TASKS",
    "build_job",
]
