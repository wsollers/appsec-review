"""Small LLVM IR programs for tests of the model generator."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any, cast

from appsec_review.lean.determination._fields import plain
from appsec_review.lean.determination.component import ExternalAssumption
from appsec_review.lean.extract import manifest
from appsec_review.lean.extract.library import Library
from appsec_review.lean.extract.translate import Project, Refused, Translated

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


def model(text: str) -> str:
    """The Lean text of the function ``f``, which must have a model."""
    p = project(text)
    assert not refusals(p, "f")
    return Library(p).module(("0.cpp", "f")).text


def assumptions(p: Project) -> tuple[str, ...]:
    """What the model of ``f`` takes for granted, without a capture or a call graph.

    Every assumption goes through the reader that later jobs use, which refuses one it does not allow."""
    result = p.translate("0.cpp", "f")
    assert isinstance(result, Translated)

    def note(item: Any) -> str:
        read = ExternalAssumption.from_mapping(plain(item)) if isinstance(item, ExternalAssumption) else item
        return str(read.assumption_id)

    builder = SimpleNamespace(
        base=(),
        library=SimpleNamespace(recursive=lambda _: [], table=lambda _: None, state=lambda _: result.state),
        program=SimpleNamespace(by_key={"key": ("0.cpp", "f")}),
        outside=SimpleNamespace(
            library=lambda _, symbol: SimpleNamespace(assumption_id=f"library:{symbol}"),
            storage=lambda s: SimpleNamespace(assumption_id=f"storage:{s.name}"),
        ),
        note=note,
        graph=SimpleNamespace(rows={"key": SimpleNamespace(qualified_name="f")}, digest=lambda *_: "0" * 64),
    )
    return manifest._Builder.assumption_ids(cast(Any, builder), "key", "f", result)
