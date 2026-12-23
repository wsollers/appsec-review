"""The digest of a function's closure covers thousands of functions, and every contract asks for it again."""
from __future__ import annotations

import pytest

from appsec_review.lean.determination import inventory
from appsec_review.lean.determination.identity import DependencyKind
from appsec_review.lean.determination.inventory import CODE_DEPENDENCIES, CallGraph
from appsec_review.storage.atomic import canonical_json_sha256
from tests.unit.lean_determination.examples import Target


def test_each_digest_is_computed_only_once(monkeypatch: pytest.MonkeyPatch) -> None:
    graph, hashed = CallGraph(Target().graph.inventory), []

    def count(value: object) -> str:
        hashed.append(value)
        return canonical_json_sha256(value)

    monkeypatch.setattr(inventory, "canonical_json_sha256", count)
    wanted = [(kind, key) for kind in sorted(CODE_DEPENDENCIES) for key in sorted(graph.rows)]
    first, computed = [graph.digest(*item) for item in wanted], len(hashed)
    assert computed
    assert [graph.digest(*item) for item in wanted] == first
    assert len(hashed) == computed


def test_a_kept_digest_stays_with_its_function_and_kind() -> None:
    kept = CallGraph(Target().graph.inventory)
    for kind in (*sorted(CODE_DEPENDENCIES), *sorted(CODE_DEPENDENCIES)):
        for key in (*sorted(kept.rows), "no such function"):
            assert kept.digest(kind, key) == CallGraph(kept.inventory).digest(kind, key), (kind, key)
    with pytest.raises(ValueError, match="not a code dependency"):
        kept.digest(DependencyKind.TRANSLATOR, next(iter(kept.rows)))
