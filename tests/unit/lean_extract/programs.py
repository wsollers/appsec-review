"""Small LLVM IR programs for tests of the model generator."""

from __future__ import annotations

from appsec_review.lean.extract.translate import Project, Refused

TARGET = """target datalayout = "e-m:e-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128"
target triple = "x86_64-pc-linux-gnu"
"""


def project(*units: str, boundary: tuple[str, ...] = ()) -> Project:
    """A program of units named ``0.cpp``, ``1.cpp``..."""
    p = Project(boundary)
    for n, text in enumerate(units):
        p.add_unit(f"{n}.cpp", TARGET + text)
    return p


def refusals(p: Project, symbol: str, unit: str = "0.cpp") -> list[tuple[str, str]]:
    result = p.translate(unit, symbol)
    return [(r.construct, r.detail) for r in result.reasons] if isinstance(result, Refused) else []
