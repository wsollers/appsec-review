"""The comparison of two snapshots finds exactly the digests that differ."""

from __future__ import annotations

import random
from dataclasses import replace

import pytest

from appsec_review.lean.determination import vocabulary as V
from appsec_review.lean.determination.changes import diff_inventories
from appsec_review.lean.determination.inventory import CallGraph, FunctionFingerprint
from tests.unit.lean_determination.examples import Target, function


VALUES = ("1" * 64, "2" * 64)


def _functions(pick: random.Random, names: list[str], known: list[str]) -> tuple[FunctionFingerprint, ...]:
    return tuple(function(name, 1 + 10 * n, pick.choice("ab"), tuple(sorted(pick.sample(known, pick.randint(0, 2)))),
                          address_taken=pick.random() < .15, has_indirect_calls=pick.random() < .15,
                          values_elsewhere_sha256=pick.choice([None, None, *VALUES]))
                 for n, name in enumerate(names))


def _edited(pick: random.Random, old: tuple[FunctionFingerprint, ...]) -> tuple[FunctionFingerprint, ...]:
    """A few changes to a program: functions that go, come, call others or have their address taken."""
    kept = [row for row in old if pick.random() > .1]
    names = [row.key for row in kept] + ["new"] * (pick.random() < .3)
    rows = [row if pick.random() > .2 else _functions(pick, [row.key], names)[0] for row in kept]
    rows = [replace(row, address_taken=not row.address_taken) if pick.random() < .05 else row for row in rows]
    rows = [replace(row, values_elsewhere_sha256=pick.choice([None, *VALUES])) if pick.random() < .05 else row for row in rows]
    rows += _functions(pick, names[len(kept):], names)
    return tuple(replace(row, callees=tuple(name for name in row.callees if name in names)) for row in rows)


@pytest.mark.parametrize("seed", range(4))
def test_the_causes_agree_with_the_digests(seed: int) -> None:
    pick = random.Random(seed)
    names = [f"f{n}" for n in range(8)]
    met: set[tuple[bool, bool]] = set()
    for _ in range(150):
        before = _functions(pick, names, names)
        old, new = (CallGraph(replace(graph.inventory, before_main=pick.choice([None, (), ("main",)]) if pick.random() < .1 else ()))
                    for graph in (Target("one", before).graph, Target("two", _edited(pick, before)).graph))
        for row in diff_inventories(old, new):
            if row.change in {V.FunctionChangeKind.ADDED, V.FunctionChangeKind.REMOVED}:
                assert (row.key in old.rows) != (row.key in new.rows)
                continue
            own, closure, callers = (old.own_digest(row.key) != new.own_digest(row.key), *(
                old.digest(kind, row.key) != new.digest(kind, row.key)
                for kind in (V.DependencyKind.FUNCTION_CLOSURE, V.DependencyKind.DIRECT_CALLERS)))
            relinked = old.callees(row.key) != new.callees(row.key)
            assert (V.ChangeCause.DIRECT_CALLERS in row.causes) == callers
            assert (V.ChangeCause.CALLEE in row.causes) == (closure and (not own or relinked))
            assert (row.change is V.FunctionChangeKind.CHANGED) == own
            assert (row.change is V.FunctionChangeKind.UNCHANGED) == (not own and not closure and not callers)
            met.add((closure, callers))
    assert len(met) == 4


def test_a_small_edit_does_not_hash_the_program_again(monkeypatch: pytest.MonkeyPatch) -> None:
    """Two digests for each function of a real program took minutes."""
    chain = tuple(function(f"f{n}", 1 + 10 * n, "body", (f"f{n - 1}",) if n else ()) for n in range(50))
    old = Target("one", chain).graph
    new = Target("two", (function("f0", 1, "other"), *chain[1:])).graph
    asked: list[str] = []
    monkeypatch.setattr(CallGraph, "digest", lambda self, kind, key: asked.append(key))
    changes = {row.key: row.change for row in diff_inventories(old, new)}
    assert changes.pop("main") is V.FunctionChangeKind.UNCHANGED
    assert changes.pop("f0") is V.FunctionChangeKind.CHANGED
    assert set(changes.values()) == {V.FunctionChangeKind.AFFECTED} and not asked
