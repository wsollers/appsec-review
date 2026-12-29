"""The program store of every C++ database: which functions outside input can reach."""

from .job import build_job

__all__ = ["build_job"]