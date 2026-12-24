"""The lemma library in the pinned Lean image: every lemma, and a whole function proved with it.

A change to ``CxxModel`` that breaks a lemma fails here. Skips, naming the gap, when Docker or the Lean
image is missing.

``LeanBuild`` takes the lock that keeps Lean to one container per host. Do not hold it around this file.
"""
from __future__ import annotations

from dataclasses import replace
from hashlib import sha256
from pathlib import Path
import re
import shutil
import subprocess

import pytest

from appsec_review.lean.contracts import ALLOWED_STANDARD_AXIOMS, LEAN_IMAGE_TAG_DEFAULT
from appsec_review.lean.determination.checker import ProofChecker
from appsec_review.lean.determination.identity import Tool
from appsec_review.lean.determination.model import LeanModule
from appsec_review.lean.extract.library import LeanBuild, Library, support_digest
from appsec_review.lean.proof_library import proof_library_modules
from appsec_review.lean.runner import LeanContainerRunner
from tests.unit.lean_determination.examples import Target, claim
from tests.unit.lean_determination.scenes import Scene, ensures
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
    lemmas = re.findall(r"^(?:@\[[^\]\n]*\]\s)?theorem ([\w.']+)", code, re.MULTILINE)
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

# Compiled from this made-up C++, whose function `fill` is outside the model:
#   struct Row { const unsigned char *data; unsigned n; };
#   int fill(unsigned char *out, int n);
#   int last(const Row *row, const char *name, unsigned char *out) {
#     if (row->n == 0 || name[0] == 0) return 0;
#     fill(out, 4);
#     return row->data[row->n - 1] + out[3];
#   }
LAST = """
%struct.Row = type { ptr, i32 }

define dso_local noundef i32 @last(ptr noundef %row, ptr noundef %name, ptr noundef %out) {
entry:
  %retval = alloca i32, align 4
  %row.addr = alloca ptr, align 8
  %name.addr = alloca ptr, align 8
  %out.addr = alloca ptr, align 8
  store ptr %row, ptr %row.addr, align 8
  store ptr %name, ptr %name.addr, align 8
  store ptr %out, ptr %out.addr, align 8
  %0 = load ptr, ptr %row.addr, align 8
  %n = getelementptr inbounds %struct.Row, ptr %0, i32 0, i32 1
  %1 = load i32, ptr %n, align 8
  %cmp = icmp eq i32 %1, 0
  br i1 %cmp, label %if.then, label %lor.lhs.false

lor.lhs.false:
  %2 = load ptr, ptr %name.addr, align 8
  %arrayidx = getelementptr inbounds i8, ptr %2, i64 0
  %3 = load i8, ptr %arrayidx, align 1
  %conv = sext i8 %3 to i32
  %cmp1 = icmp eq i32 %conv, 0
  br i1 %cmp1, label %if.then, label %if.end

if.then:
  store i32 0, ptr %retval, align 4
  br label %return

if.end:
  %4 = load ptr, ptr %out.addr, align 8
  %call = call noundef i32 @fill(ptr noundef %4, i32 noundef 4)
  %5 = load ptr, ptr %row.addr, align 8
  %data = getelementptr inbounds %struct.Row, ptr %5, i32 0, i32 0
  %6 = load ptr, ptr %data, align 8
  %7 = load ptr, ptr %row.addr, align 8
  %n2 = getelementptr inbounds %struct.Row, ptr %7, i32 0, i32 1
  %8 = load i32, ptr %n2, align 8
  %sub = sub i32 %8, 1
  %idxprom = zext i32 %sub to i64
  %arrayidx3 = getelementptr inbounds i8, ptr %6, i64 %idxprom
  %9 = load i8, ptr %arrayidx3, align 1
  %conv4 = zext i8 %9 to i32
  %10 = load ptr, ptr %out.addr, align 8
  %arrayidx5 = getelementptr inbounds i8, ptr %10, i64 3
  %11 = load i8, ptr %arrayidx5, align 1
  %conv6 = zext i8 %11 to i32
  %add = add i32 %conv4, %conv6
  store i32 %add, ptr %retval, align 4
  br label %return

return:
  %12 = load i32, ptr %retval, align 4
  ret i32 %12
}

declare noundef i32 @fill(ptr noundef, i32 noundef)
"""

NEEDS = ("aligned(row, 8)", "readable(row, 16)", "initialized(row, 16)", "plain(ptr(row), u32(row + 8))",
         "terminated(name)", "writable(out, 4)", "separate(out, 4, row, 16)", "separate(out, 4, ptr(row), u32(row + 8))")
FILL = ("i32 (ptr, i32)", "returns; requires writable(arg1, arg2.toNat); changes arg1, arg2.toNat; "
        "ensures plain(arg1, arg2.toNat) ∧ result.toInt ≥ 0")

LAST_PROOF = """import CxxProof
import {module}

open Determination {module} CxxModel CxxProof

theorem Proof.holds : {constant} := by
  intro ext hext m row name out ⟨_, _, ha, hr, hi, ⟨⟨hp, hn⟩, hd⟩, hl, hw, hs, _, hs'⟩
  refine ⟨0, ?_⟩
  obtain ⟨b, o, K, A, k, rfl, hb, _, h0, h1⟩ := of_readable hr
  simp only [aligned_iff hb, moved_loc] at ha hn hd hs'
  obtain ⟨p, Hp, ep⟩ := of_pointer hb hp
  obtain ⟨n, Hn, en⟩ := of_number hb hn
  simp only [ep, en, Option.getD_some] at hd hs'
  obtain ⟨c, oc, K', A', k', rfl, hc, hcw, _, h2, h3⟩ := of_writable hw
  obtain ⟨d, od, Kd, Ad, kd, rfl, hD, _, h4, h5⟩ := of_readable (readable_of_plain hd)
  obtain ⟨e, oe, Ke, Ae, ke, rfl, hE, _⟩ := of_readable (readable_of_length hl)
  obtain ⟨r, ht, hrr, er⟩ := of_length hE hl
  have hd := ((plain_iff hD).mp hd).2
  rw [separate_iff] at hs hs'
  apply returned_of
  unfold Model.x0_cpp.last.run
  cxx_step wp_ptrIndex
  cxx_step wp_loadInt hb Hn
  refine wp_if (fun h => ?_) (fun h => ?_)
  · exact ⟨fun _ => compared_of hb hb (.refl _ _), by decide, unchanged_of hb hb (.refl _ _)⟩
  cxx_step wp_loadChar hE ht with v _ h6
  refine wp_if (fun h => ?_) (fun h => ?_)
  · exact ⟨fun _ => compared_of hb hb (.refl _ _), by decide, unchanged_of hb hb (.refl _ _)⟩
  have possible : ∃ value' after', Answer0 m (.loc c oc) 4#32 (.ok value' after') := by
    obtain ⟨w1, w2⟩ := written (o := oc) hc (List.replicate 4 (.val 0#8))
    have hc' := hc.same w2
    exact ⟨_, _, by rw [taken_eq w1 hc'], _, rfl, (plain_iff hc').mpr ⟨by cxx_side, w1.nums_fill⟩,
      by show (0#32).toInt ≥ 0; decide⟩
  cxx_step wp_ext_int (hext m (.loc c oc) 4#32 hw possible) with x m1 ⟨e1, _, ⟨⟩, e2, e3⟩
  have s : Same (outside c oc 4) m { m1 with calls := m.calls + 1 } := same_answer e1 same_taken
  replace e2 : plain' { m1 with calls := m.calls + 1 } (.loc c oc) 4 = true := e2
  generalize ({ m1 with calls := m.calls + 1 } : Mem) = m2 at s e2 ⊢
  have hb0 := hb
  cxx_keep s at hb Hp Hn hD hd hc
  cxx_step wp_loadPtr hb Hp
  cxx_step wp_ptrIndex
  cxx_step wp_loadInt hb Hn
  have hn0 : 0 < n.toNat := by simp at *; grind
  have en1 : (BitVec.setWidth 64 (n - 1#32)).toInt = n.toNat - 1 := by cxx_num
  rw [en1]
  cxx_step wp_ptrIndex
  cxx_step wp_loadNum hD hd with x9 _
  cxx_step wp_ptrIndex
  cxx_step wp_loadNum hc ((plain_iff hc).mp e2).2 with x11 _
  exact ⟨fun _ => compared_of hb0 hb s, by cxx_num, unchanged_of hb0 hb s⟩
"""


def test_a_rendered_statement_is_proved_with_the_lemmas_about_its_words(tmp_path: Path) -> None:
    model = Library(project(LAST)).module(("0.cpp", "last"))
    scene = Scene.of(*NEEDS, parameters=(("row", "const Row *", "Ptr"), ("name", "const char *", "Ptr"),
                                         ("out", "unsigned char *", "Ptr")), model=model.name, outside={"fill": FILL})
    path = Path(*model.name.split(".")).with_suffix(".lean")
    (tmp_path / path).parent.mkdir(parents=True)
    (tmp_path / path).write_text(model.text)
    scene = replace(scene, manifest=replace(
        scene.manifest, support_library=Tool("CxxModel", "1", support_digest()),
        modules=(LeanModule(model.name, path.as_posix(), sha256(model.text.encode()).hexdigest()),)))
    frozen = scene.frozen(claim(Target(), cwe="CWE-20", hint=None), ensures("result.toNat ≤ 510 ∧ unchanged(row, 16)"))
    statement, checker = frozen.statement, ProofChecker(ROOT, tmp_path / "run")

    question = checker.prepare(checker.compile_model(scene.manifest, tmp_path), frozen)
    done = checker.check(question, "Proof.holds", LAST_PROOF.replace("{module}", statement.module)
                         .replace("{constant}", statement.constant))

    assert done.evidence is not None, done.detail
