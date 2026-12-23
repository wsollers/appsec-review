"""The lemma library in the pinned Lean image: every lemma, and a whole function proved with it.

A change to ``CxxModel`` that breaks a lemma fails here. Skips, naming the gap, when Docker or the Lean
image is missing.

``LeanBuild`` takes the lock that keeps Lean to one container per host. Do not hold it around this file.
"""
from __future__ import annotations

from pathlib import Path
import re
import shutil
import subprocess

import pytest

from appsec_review.lean.contracts import ALLOWED_STANDARD_AXIOMS, LEAN_IMAGE_TAG_DEFAULT
from appsec_review.lean.extract.library import LeanBuild, Library
from appsec_review.lean.proof_library import proof_library_modules
from appsec_review.lean.runner import LeanContainerRunner
from tests.unit.lean_extract.programs import project

ROOT = Path(__file__).resolve().parents[3]


def _lean_ready() -> bool:
    return shutil.which("docker") is not None and subprocess.run(
        ["docker", "image", "inspect", LEAN_IMAGE_TAG_DEFAULT], capture_output=True).returncode == 0


pytestmark = pytest.mark.skipif(not _lean_ready(), reason=f"{LEAN_IMAGE_TAG_DEFAULT} is not built")

# Compiled from this made-up C++, which has a local variable, a write to memory, a loop and a call:
#   void bump(unsigned char *cell) { *cell = *cell + 1; }
#   int tally(const unsigned char *text, unsigned n) {
#     unsigned char seen[4] = {};
#     for (unsigned i = 0; i < n; ++i) bump(&seen[text[i] & 3]);
#     return seen[0];
#   }
IR = """
define dso_local void @bump(ptr noundef %cell) {
entry:
  %cell.addr = alloca ptr, align 8
  store ptr %cell, ptr %cell.addr, align 8
  %0 = load ptr, ptr %cell.addr, align 8
  %1 = load i8, ptr %0, align 1
  %conv = zext i8 %1 to i32
  %add = add nsw i32 %conv, 1
  %conv1 = trunc i32 %add to i8
  %2 = load ptr, ptr %cell.addr, align 8
  store i8 %conv1, ptr %2, align 1
  ret void
}

define dso_local noundef i32 @tally(ptr noundef %text, i32 noundef %n) {
entry:
  %text.addr = alloca ptr, align 8
  %n.addr = alloca i32, align 4
  %seen = alloca [4 x i8], align 1
  %i = alloca i32, align 4
  store ptr %text, ptr %text.addr, align 8
  store i32 %n, ptr %n.addr, align 4
  call void @llvm.lifetime.start.p0(i64 4, ptr %seen)
  call void @llvm.memset.p0.i64(ptr align 1 %seen, i8 0, i64 4, i1 false)
  call void @llvm.lifetime.start.p0(i64 4, ptr %i)
  store i32 0, ptr %i, align 4
  br label %for.cond

for.cond:
  %0 = load i32, ptr %i, align 4
  %1 = load i32, ptr %n.addr, align 4
  %cmp = icmp ult i32 %0, %1
  br i1 %cmp, label %for.body, label %for.cond.cleanup

for.cond.cleanup:
  call void @llvm.lifetime.end.p0(i64 4, ptr %i)
  br label %for.end

for.body:
  %2 = load ptr, ptr %text.addr, align 8
  %3 = load i32, ptr %i, align 4
  %idxprom = zext i32 %3 to i64
  %arrayidx = getelementptr inbounds i8, ptr %2, i64 %idxprom
  %4 = load i8, ptr %arrayidx, align 1
  %conv = zext i8 %4 to i32
  %and = and i32 %conv, 3
  %idxprom1 = sext i32 %and to i64
  %arrayidx2 = getelementptr inbounds [4 x i8], ptr %seen, i64 0, i64 %idxprom1
  call void @bump(ptr noundef %arrayidx2)
  br label %for.inc

for.inc:
  %5 = load i32, ptr %i, align 4
  %inc = add i32 %5, 1
  store i32 %inc, ptr %i, align 4
  br label %for.cond

for.end:
  %arrayidx3 = getelementptr inbounds [4 x i8], ptr %seen, i64 0, i64 0
  %6 = load i8, ptr %arrayidx3, align 1
  %conv4 = zext i8 %6 to i32
  call void @llvm.lifetime.end.p0(i64 4, ptr %seen)
  ret i32 %conv4
}

declare void @llvm.lifetime.start.p0(i64 immarg, ptr nocapture)
declare void @llvm.lifetime.end.p0(i64 immarg, ptr nocapture)
declare void @llvm.memset.p0.i64(ptr nocapture writeonly, i8, i64, i1 immarg)
"""

PROOFS = """import CxxProof
import Model.x0_cpp.tally
open CxxModel CxxProof

namespace Tally

/-- One cell of a block is a number before and after, and nothing else changes. -/
theorem bump {E : Ends} (hb : Blk m b K A k) (hw : K.writable = true) (h : Nums m b o 1) :
    wp (Model.x0_cpp.bump.run (.loc b o)) (fun _ m' => Nums m' b o 1 ∧ Same (outside b o 1) m m') E m := by
  have hr := h.bound hb
  unfold Model.x0_cpp.bump.run
  cxx_step wp_loadNum hb h with x hx
  cxx_step wp_addS with add _ ha
  cxx_step wp_storeInt hb with m1 h1 s1
  exact ⟨h1.nums, s1⟩

/-- With `n` numbers in `text`, the function returns a byte and leaves the caller's memory as it was. -/
theorem returns {n : BitVec 32} (hb : Blk m b K A k) (h : Nums m b o n.toNat) :
    ∃ fuel r m', Model.x0_cpp.tally.run fuel (.loc b o) n m = .ok r m' ∧ r.toNat < 256 ∧ Quiet m m' := by
  refine ⟨n.toNat + 1, wp_returns (Q := fun (r : BitVec 32) m' => r.toNat < 256 ∧ Quiet m m') ?_⟩
  have := hb.rank
  unfold Model.x0_cpp.tally.run
  rw [wp_withFrame]
  cxx_step wp_alloca with c m1 r hc s1
  cxx_step wp_lifetimeStart hc.local with m2 hc s2
  cxx_step wp_memset hc with m3 h3 s3
  cxx_keep s3 at hc
  have q : Quiet m m3 := (s1.trans s2).trans s3
  refine wp_loop (fun k (i : BitVec 32) m' => k = n.toNat - i.toNat ∧ i.toNat ≤ n.toNat ∧
    Quiet m m' ∧ Blk m' c .stack 1 4 ∧ Nums m' c 0 4) ?_ _ (n.toNat) _ _ ?_ (by omega)
  · rintro j next i m' ⟨rfl, hi, q, hc, hn⟩ ih
    unfold Model.x0_cpp.tally.loop_for_cond
    cxx_keep q at hb h
    refine wp_if (fun hlt => ?_) (fun hlt => ?_)
    · have hlt : i.toNat < n.toNat := by cxx_num
      have e : (BitVec.setWidth 64 i).toInt = i.toNat := by cxx_num
      rw [e]
      cxx_step wp_ptrIndex
      cxx_step wp_loadNum hb h with ch _
      have hm := and_le (BitVec.setWidth 32 ch) 3#32
      cxx_let ix hx
      have hix : ix.toInt = ((BitVec.setWidth 32 ch) &&& 3#32).toNat := by subst hx; cxx_num
      cxx_step wp_checkIndex
      cxx_step wp_ptrAdd hc
      cxx_step wp_imp (bump hc rfl (hn.sub (by cxx_side) (by cxx_side))) with - m4 ⟨h4, s4⟩
      refine ih _ _ _ ?_ ⟨rfl, ?_, q.trans s4, hc.same s4, hn.write s4 h4⟩ <;> cxx_num
    · cxx_step wp_loadNum hc hn with r _
      cxx_step wp_lifetimeEnd hc.local with m4 hc s4
      exact ⟨by cxx_num, (q.trans s4).pop⟩
  · exact ⟨rfl, by cxx_num, q, hc, h3.nums_fill⟩

end Tally
"""


def _build(folder: Path) -> LeanBuild:
    build = LeanBuild(LeanContainerRunner(repository_root=ROOT, run_root=folder), folder / "lean")
    build.add(proof_library_modules())
    return build


def test_every_lemma_is_proved_from_the_standard_axioms_alone(tmp_path: Path) -> None:
    code = "".join(re.sub(r"/-.*?-/", "", text, flags=re.DOTALL) for text in proof_library_modules().values())
    lemmas = re.findall(r"^(?:@\[[^\]\n]*\] ?)?theorem ([\w.']+)", code, re.MULTILINE)
    build = _build(tmp_path)
    build.add({"Axioms": "import CxxProof\n" + "".join(f"#print axioms CxxProof.{name}\n" for name in lemmas)})

    assert build.compile(["Axioms"]) == {}

    log = (build.folder / "out/Axioms.log").read_text()
    used = dict(re.findall(r"'CxxProof\.([\w.']+)' depends on axioms: \[([^\]]*)\]", log))
    free = re.findall(r"'CxxProof\.([\w.']+)' does not depend on any axioms", log)
    assert sorted([*used, *free]) == sorted(lemmas)
    assert {name: axioms for name, axioms in used.items()
            if not {row.strip() for row in axioms.split(",")} <= ALLOWED_STANDARD_AXIOMS} == {}


def test_a_function_with_a_loop_and_a_call_is_proved_from_its_model(tmp_path: Path) -> None:
    models = Library(project(IR))
    build = _build(tmp_path)
    build.add({module.name: module.text for module in (models.module(("0.cpp", name)) for name in ("bump", "tally"))})
    build.add({"Proofs": PROOFS})

    assert build.compile(["Proofs"]) == {}
