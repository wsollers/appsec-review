"""Statements about functions during which a call to outside code changes memory that no argument leads to."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import replace

import pytest

from appsec_review.lean.determination import vocabulary as V
from appsec_review.lean.determination.component import ElsewhereRow, ExternalAssumption, FactKeepers
from appsec_review.lean.determination.render import NotRendered
from tests.unit.lean_determination.scenes import NO_UB, Scene, ensures
from tests.unit.lean_determination.test_outside import definition, why

CONNECTION = (("this_", "Connection *", "Ptr"), ("n", "int", "BitVec 32"))
LOG = "returns; requires terminated(arg1); changes elsewhere"
RING, COUNT = "RING", "COUNT"
FACTS = {RING: "plain(this_, 32)", COUNT: "i32(this_ + 8) ≤ 1023"}


def fact(name: str, text: str, *kept_by: str, listed: tuple[str, ...] = ("parse", "read_u16")) -> ExternalAssumption:
    return ExternalAssumption(
        name, V.AssumptionKind.DATA_INVARIANT, f"{name} holds.", V.Guarantor.COMPONENT_OWNER, "the class",
        V.FormalRole.HYPOTHESIS, text, V.AuthorKind.HUMAN, (), (), FactKeepers(("Connection",), (), kept_by or listed, ()))


def table(*rows: ElsewhereRow) -> ExternalAssumption:
    return ExternalAssumption(
        "LOG-LINES", V.AssumptionKind.LIBRARY_BEHAVIOR, "A log line changes nothing else and releases nothing.",
        V.Guarantor.LIBRARY, "log", V.FormalRole.HYPOTHESIS, None, V.AuthorKind.HUMAN, (), (), elsewhere=rows)


def logging(row: str | None = "changes this_ + 8, 4", *needs: str, keeps: tuple[str, ...] = (),
            outside: Mapping[str, tuple[str, str]] | None = None, facts: Mapping[str, str] | None = None,
            parameters: tuple[tuple[str, str, str], ...] = CONNECTION) -> Scene:
    """``parse`` works on a connection and calls ``log``. ``row`` says what that changes in the connection."""
    outside = outside or {"log": ("void (ptr, i32)", LOG)}
    scene = Scene.of(*(needs or ("plain(this_, 32)",)), parameters=parameters, outside=outside)
    rows = [ElsewhereRow(("parse",), row, keeps, ("read_u16",) if keeps else ())] if row is not None else [
        ElsewhereRow(("read_u16",), "changes nothing")]
    known = [replace(item, limits=("LOG-LINES",)) if item.lean_expr is not None and "elsewhere" in item.lean_expr else item
             for item in scene.contract.assumptions]
    contract = replace(scene.contract, assumptions=(
        *known, *(fact(name, text) for name, text in (facts or FACTS).items() if name in keeps), table(*rows)))
    return replace(scene, contract=contract, manifest=replace(scene.manifest, contract=contract.ref))