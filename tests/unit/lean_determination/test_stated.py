"""Reading a statement's own Lean text back, for a search that aims at what it says."""
from __future__ import annotations

import pytest

from appsec_review.lean.determination import stated
from appsec_review.lean.determination.proposition import Property
from appsec_review.lean.determination.vocabulary import PropertyTemplate
from tests.unit.lean_determination.scenes import NO_UB, Scene, ensures

OUT = (("n", "unsigned int", "BitVec 32"), ("out", "size_t *", "Ptr"))


@pytest.mark.parametrize("said, expected", (
    (ensures("initialized(out, 8)"), True), (ensures("n.toNat = 0 -> plain(out, n.toNat)"), True),
    (ensures("initialized(out, 8) /\\ u64(out) = 0"), False), (ensures("u64(out) = old(u64(out))"), False),
    (ensures("same(out, out + 8, 8)"), False), (ensures("terminated(out)"), False), (NO_UB, False),
    (Property(PropertyTemplate.POSTCONDITION, ensures="initialized(out, 8)", may_throw=True), True)))
def test_only_a_statement_about_unset_bytes_counts_them(said: Property, expected: bool) -> None:
    statement = Scene.of("writable(out, 16)", parameters=OUT, result="Bool", model="Model.t.f").statement(said)
    assert stated.read(statement, statement.constant.rpartition(".")[0]).about_unset_bytes is expected
