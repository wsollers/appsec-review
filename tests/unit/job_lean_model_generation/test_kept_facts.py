"""A manifest made with what an earlier one of the same library found is the one made from nothing."""
from __future__ import annotations

from collections import Counter
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from appsec_review.lean.extract.boundary import bounded_program
from appsec_review.lean.extract.elements import ElementLimits
from appsec_review.lean.extract.inventory import Origins
from appsec_review.lean.extract.library import Key
from appsec_review.lean.extract.limits import UNDESCRIBED, Limits, Place
from appsec_review.lean.extract.manifest import (
    ModelFacts, ModelPackage, Toolchain, build_manifest, component_library,
)
from tests.unit.job_lean_model_generation import fakes
from tests.unit.job_lean_model_generation.test_boundary import Code

FILES = {"a.c": "low and 1\nhigh and 2\nlimit read table\nnext call low high puts\nlast call next limit\nalone and 3\n"}


def test_kept_facts_change_nothing_but_the_work(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    code = Code(tmp_path, FILES, ("last", "alone"))
    contract, pinned = code.contract(), code.contract("puts")
    said = [replace(row, lean_expr="returns") if row.assumption_id == "external:puts" else row
            for row in pinned.assumptions]
    pinned = replace(pinned, assumptions=tuple(said))
    program = bounded_program(contract, code.program)
    asked: Counter[tuple[type[Limits], str]] = Counter()
    places = Limits.places

    def counted(self: Limits, key: Key, own: Any = None, described: Any = UNDESCRIBED) -> list[Place]:
        asked[type(self), key[1]] += 1
        return places(self, key, own, described)

    monkeypatch.setattr(Limits, "places", counted)

    def make(contract: Any, facts: ModelFacts | None, **given: Any) -> ModelPackage:
        return build_manifest(program, code.graph, contract, Toolchain(fakes.LEAN, fakes.LEAN, fakes.IMAGE),
                              Origins(program.capture.source_root, {"/": fakes.IMAGE}), "manifest:packets",
                              library=facts and facts.library, facts=facts, **given)

    def modeled(package: ModelPackage) -> set[str]:
        return {row.linkage_name for row in package.manifest.functions if row.modeled}

    everything = {"low", "high", "limit", "next", "last", "alone"}
    facts = ModelFacts(component_library(contract, program, code.graph), code.graph)
    low = next(name for name in make(contract, facts).modules if name.endswith(".low"))
    cases: list[tuple[Any, dict[str, Any], set[str]]] = [
        (contract, {}, everything),
        (contract, {"different": {("a.c", "high"): "The build has other code."}}, {"low", "limit", "alone"}),
        (pinned, {}, everything),
        (pinned, {"rejected": {low: "error: made up"}}, {"high", "limit", "alone"}),
        (contract, {}, everything),
    ]
    kept = [make(c, facts, **given) for c, given, _ in cases]
    # The description of ``puts`` can matter only for the two functions that reach it.
    once = dict.fromkeys(everything, 1) | {"next": 2, "last": 2}
    assert asked == {(kind, name): times for kind in (Limits, ElementLimits) for name, times in once.items()}

    for (c, given, expected), package in zip(cases, kept, strict=True):
        assert modeled(package) == expected
        assert package == make(c, None, **given)


def test_facts_about_another_library_are_refused(tmp_path: Path) -> None:
    code = Code(tmp_path, FILES, ("alone",))
    contract = code.contract()
    library, other = (component_library(contract, code.program, code.graph) for _ in range(2))
    with pytest.raises(ValueError, match="another library"):
        build_manifest(code.program, code.graph, contract, Toolchain(fakes.LEAN, fakes.LEAN, fakes.IMAGE),
                       Origins(code.program.capture.source_root, {"/": fakes.IMAGE}), "manifest:packets",
                       library=library, facts=ModelFacts(other, code.graph))
