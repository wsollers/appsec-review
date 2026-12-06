"""Clang-Tidy and Clang Static Analyzer producer for accepted C/C++ scopes."""

from .job import CONSUMES, JOB_ID, PRODUCES, TOOL_ID, build_job

__all__ = ["CONSUMES", "JOB_ID", "PRODUCES", "TOOL_ID", "build_job"]
