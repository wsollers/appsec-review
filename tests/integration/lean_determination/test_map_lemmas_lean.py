"""Functions that use a ``std::map``, compiled from C++ and proved free of undefined behavior for every valid map.

The proofs are in ``map_proofs/`` and build on ``lean/map_lemmas``. A change to a lemma, to ``CxxMaps`` or to the
generated code that breaks them fails here. Skips, naming the gap, when Docker or an image is missing.
"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, replace
from pathlib import Path

import pytest

from appsec_review.jobs.job_lean_determination.pieces import Draft, Lemma, assemble
from appsec_review.lean.determination.checker import ProofChecker, ProofModule
from appsec_review.lean.determination.identity import Tool
from appsec_review.lean.extract.library import support_digest
from appsec_review.lean.map_lemmas import map_lemmas, with_map_lemmas
from appsec_review.lean.map_lemmas.shapes import OPENED, map_functions
from tests.integration.lean_determination.test_checker_lean import listed
from tests.integration.lean_determination.test_counterexample_containers import ROOT, compile_and_model
from tests.unit.lean_determination.examples import Target, claim
from tests.unit.lean_determination.scenes import NO_UB, Scene

UNIT = "src/t.cpp"
SOURCE = """\
#include <map>
using Table = std::map<unsigned long, unsigned long>;
unsigned long total(const Table& t) { unsigned long n = 0; for (const auto& e : t) n += e.second; return n; }
unsigned long value(const Table& t, unsigned long k) { auto at = t.find(k); return at == t.end() ? 0 : at->second; }
void put(Table& t, unsigned long k, unsigned long v) { t[k] = v; }
void drop(Table& t, unsigned long k) { auto at = t.find(k); if (at != t.end()) t.erase(at); }
"""
FUEL, KEY, VALUE = ("fuel", "", "Nat"), ("k", "unsigned long", "BitVec 64"), ("v", "unsigned long", "BitVec 64")
READ, CHANGED = ("t", "const Table &", "Ptr"), ("t", "Table &", "Ptr")


@dataclass(frozen=True)
class Asked:
    """A function, the modules of its proof and what the last of them says about it."""

    symbol: str
    parameters: tuple[tuple[str, str, str], ...]
    result: str
    modules: tuple[str, ...]
    lemma: str
    may_throw: bool = False
    generated: bool = False


ASKED = {
    "total": Asked("_Z5totalRKSt3mapImmSt4lessImESaISt4pairIKmmEEE", (READ,), "BitVec 64",
                   ("MapEnd", "MapWalk"), "Total.total_ok h vals"),
    "value": Asked("_Z5valueRKSt3mapImmSt4lessImESaISt4pairIKmmEEEm", (READ, KEY), "BitVec 64",
                   ("MapValue",), "Value.value_ok (k := k) h vals", generated=True),
    "put": Asked("_Z3putRSt3mapImmSt4lessImESaISt4pairIKmmEEEmm", (CHANGED, KEY, VALUE), "Unit",
                 ("MapKey", "MapChange", "MapPlace", "MapHint", "MapNode", "MapInsert"),
                 "Put.put_ok (k := k) (v := v) (fun _ _ => trivial) h vals", may_throw=True),
    "drop": Asked("_Z4dropRSt3mapImmSt4lessImESaISt4pairIKmmEEEm", (CHANGED, KEY), "Unit",
                  ("MapDrop",), "Drop.drop_ok (k := k) h vals", generated=True),
}


def by_code(texts: Mapping[str, str], function: str) -> tuple[ProofModule, ...]:
    """The lemmas that code writes about the map functions that ``function`` calls, as the proof job hands them over."""
    made = map_functions(texts, [function])
    assert made.found and not made.unknown
    return tuple(assemble(Draft(OPENED, tuple(Lemma(one.name, one.statement, one.proof, one.offered) for one in row.lemmas)),
                          f"{row.function.rsplit('.', 1)[-1]}_1", (row.function,), (), None).module for row in made.found)


@pytest.mark.time_budget(900, reason="compiles a generated model, the lemmas about maps and a proof")
@pytest.mark.parametrize("function", sorted(ASKED))
def test_a_function_that_uses_a_map_is_proved_for_every_valid_map(tmp_path: Path, function: str) -> None:
    asked = ASKED[function]
    library = compile_and_model(tmp_path / "made", {UNIT: SOURCE}, (UNIT, ("-std=c++17",))).library
    scene = Scene.of("map(t, 16)", "each(i, u64(t + 40), plain(entry(t, 16, i), 16))", parameters=(FUEL, *asked.parameters),
                     result=asked.result, model=library.module((UNIT, asked.symbol)).name)
    scene = replace(scene, manifest=replace(scene.manifest, support_library=Tool("CxxModel", "1", support_digest()),
                                            modules=listed(tmp_path, library.texts((UNIT, asked.symbol)))))
    frozen = scene.frozen(claim(Target(), cwe="CWE-125", hint=None), replace(NO_UB, may_throw=asked.may_throw))
    statement = frozen.statement
    proofs = Path(__file__).parent / "map_proofs"
    texts = library.texts((UNIT, asked.symbol))
    proof = with_map_lemmas((
        *(by_code(texts, library.module((UNIT, asked.symbol)).name) if asked.generated else ()),
        *(ProofModule(f"AppsecReviewProof.{name}", (proofs / f"{name}.lean").read_text()) for name in asked.modules),
        ProofModule("AppsecReviewProof.Main", f"""\
import {statement.module}
import AppsecReviewProof.{asked.modules[-1]}
namespace AppsecReviewProof.Main
open CxxModel CxxProof CxxMaps
theorem holds : {statement.constant} := by
  rintro m {" ".join(name for name, *_ in asked.parameters)} ⟨_, _, hm, _, vals⟩
  obtain ⟨ns, h⟩ := listed hm
  obtain ⟨c, i, _, _, _, rfl, _⟩ := map_block h
  have vals : ∀ b ∈ ns, Nums m (.dyn b) 32 16 := fun b hb =>
    plain_nums (n := 16) (in_node (C := fun q => Determination.plain' m q 16 = true) h vals hb)
  refine ⟨ns.length + 1, ?_⟩
  unfold {statement.module}.Holds {statement.module}.outcome
  rcases wp_cases (E := {"{ threw := fun _ _ => True }" if asked.may_throw else "{}"}) ({asked.lemma}) with
    ⟨_, _, e, _⟩ | ⟨_, _, e, threw⟩ | ⟨_, _, _, stopped⟩
  · rw [e]
    trivial
  · {"rw [e]; trivial" if asked.may_throw else "exact (threw : False).elim"}
  · exact (stopped : False).elim
end AppsecReviewProof.Main
""")))
    assert proof[:len(map_lemmas())] == map_lemmas()
    checker = ProofChecker(ROOT, tmp_path / "run")

    done = checker.check(checker.prepare(checker.compile_model(scene.manifest, tmp_path), frozen), "AppsecReviewProof.Main.holds", proof)

    assert done.evidence is not None, done.detail
    assert done.evidence.proposition_sha256 == frozen.ref.sha256
