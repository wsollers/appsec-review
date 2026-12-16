"""Proof-of-concept unit-test functions for findings the judge agreed are correct (compile-checked, never run)."""

from .job import CONSUMES, JOB_ID, PRODUCES, build_job
from .package import SLIM_REPRODUCER_SCHEMA, render_slim_reproducer, slim_reproducer_file_name
from .poc_execution_gate import (
    GENERATED_CODE_EXECUTION_POLICY,
    POC_EXECUTION_BLOCKED_CODE,
    PocExecutionBlockedByPolicyError,
    SANDBOX_EXECUTION_SCHEMA,
    SANDBOX_REPRO_VALIDATION_SCHEMA,
    SandboxIsolationConstraints,
    enforce_poc_non_execution,
    guard_command_against_poc_execution,
    guard_sandbox_command,
    validate_sandbox_docker_command,
)
from .static_compile_check import (
    POC_COMPILE_CHECK_SCHEMA,
    SUPPORTED_POC_LANGUAGES,
    StaticPocCompileCheckResult,
    detect_poc_language,
    validate_static_poc_harness,
)

__all__ = [
    "CONSUMES",
    "GENERATED_CODE_EXECUTION_POLICY",
    "JOB_ID",
    "POC_COMPILE_CHECK_SCHEMA",
    "POC_EXECUTION_BLOCKED_CODE",
    "PRODUCES",
    "PocExecutionBlockedByPolicyError",
    "SANDBOX_EXECUTION_SCHEMA",
    "SANDBOX_REPRO_VALIDATION_SCHEMA",
    "SLIM_REPRODUCER_SCHEMA",
    "SUPPORTED_POC_LANGUAGES",
    "SandboxIsolationConstraints",
    "StaticPocCompileCheckResult",
    "build_job",
    "detect_poc_language",
    "enforce_poc_non_execution",
    "guard_command_against_poc_execution",
    "guard_sandbox_command",
    "render_slim_reproducer",
    "slim_reproducer_file_name",
    "validate_sandbox_docker_command",
    "validate_static_poc_harness",
]
