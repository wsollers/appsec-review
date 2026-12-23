"""The freeze job with a scripted model and the real Lean container.

The models of the target's functions are small hand-written ones in the form the model generator writes.
"""
from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path
import shutil
import subprocess
from typing import Any

import pytest

from appsec_review.lean.contracts import LEAN_IMAGE_TAG_DEFAULT
from appsec_review.lean.determination.identity import SourceLocation
from appsec_review.lean.extract import library
from appsec_review.lean.runner import LeanContainerRunner
from appsec_review.runtime import runner
from appsec_review.runtime.artifacts import unseal_tree
from tests.unit.job_lean_proposition_freeze import run
from tests.unit.lean_determination.examples import PATH, claim, sha

ROOT = Path(__file__).resolve().parents[3]
NEEDS = ("plain(p, n.toNat)", "writable(out, cap.toNat)", "separate(p, n.toNat, out, cap.toNat)")
HEAD = """\
import CxxModel
set_option linter.unusedVariables false
open CxxModel
def Model.t.NAME.site (i : Nat) : Site := ⟨"t", i⟩
def Model.t.NAME.globals : List (String × Block) := []
"""
# Copies as many bytes as a 16-bit length in front of them says, after checking it.
PARSE = """
def Model.t.parse.run (p : Ptr) (n : BitVec 64) (out : Ptr) (cap : BitVec 64) : M (BitVec 32) := do
  if BitVec.ult n 2#64 then pure 0xffffffff#32 else do
    let l ← loadInt 2 p 1 (site 0)
    let l64 := BitVec.setWidth 64 l
    if BitVec.ult (n - 2#64) l64 then pure 0xffffffff#32
    else if BitVec.ult cap l64 then pure 0xffffffff#32
    else do
      let src ← ptrAdd p 2 (site 1)
      Libc.memcpy out src l64 none none (site 2)
      pure (BitVec.setWidth 32 l)
"""
# Compiles, but takes fewer arguments than the manifest says, so no statement about it can compile.
READ = "\ndef Model.t.read_u16.run (p : Ptr) : M (BitVec 32) := do pure 0#32\n"
# Does not compile.
SERVE = "\ndef Model.t.serve.run (p : Ptr) : M (BitVec 32) := missing p\n"
COPIED = "result.toInt >= 0 -> result.toNat = old(u16(p)) /\\ same(out, p + 2, result.toNat)"

WRAPS: dict[str, Any] = {"cwe": "CWE-190", "hint": None, "title": "The size wraps around",
                         "statement": "The size that parse returns wraps around, so it is smaller than the data."}


def model_of(name: str) -> str:
    short = name.rsplit(".", 1)[1]
    body = {"parse": PARSE, "read_u16": READ, "serve": SERVE}[short]
    return HEAD.replace("NAME", short) + body.replace("(site ", f"({name}.site ")


@pytest.fixture
def repository(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[run.Bench]:
    turn = library.lean_lock
    made = run.bench(tmp_path, monkeypatch)
    monkeypatch.setattr(library, "lean_lock", turn)
    monkeypatch.setattr(run, "module_text", model_of)
    # The patch in ../conftest.py does not accept what the runner passes now. This job retrieves nothing.
    monkeypatch.setattr(runner, "_materialize_retrieval_manifest", lambda **_: (None, None, "none"))
    yield made
    unseal_tree(tmp_path)


def test_every_claim_ends_with_what_lean_said(repository: run.Bench) -> None:
    docker = shutil.which("docker")
    if docker is None or subprocess.run([docker, "image", "inspect", LEAN_IMAGE_TAG_DEFAULT], capture_output=True,
                                        check=False).returncode:
        pytest.skip(f"the Lean image {LEAN_IMAGE_TAG_DEFAULT} is not on this machine")
    if not (ROOT / "deploy/dagster/host-pins.toml").is_file():
        pytest.skip("this checkout has no deploy/dagster/host-pins.toml, which pins the Lean image")
    target = repository.target(needs=NEEDS, scope=("parse", "read_u16", "serve"))
    lean: Any = LeanContainerRunner(repository_root=ROOT, run_root=repository.root)
    reads, serves = (SourceLocation(PATH, line, None, None, name, sha("line"))
                     for line, name in ((4, "read_u16"), (24, "serve")))
    outcome = repository.freeze(
        target, [claim(target), *(claim(target, claim_id=name, source_finding_id=name, **changes) for name, changes in (
            ("V-2", WRAPS), ("V-3", {"locations": (reads,)}), ("V-4", {"locations": (serves,)})))],
        run.Model([run.answer(), run.answer(template="postcondition", ensures=COPIED), run.answer("read_u16")]), lean,
        workers=1)
    assert set(outcome.frozen) == {"V-1", "V-2"}
    assert outcome.unfrozen["V-3"].undecided_reason == "property_not_expressible"
    refused = outcome.row("V-3").tries
    assert [row.result.value for row in refused] == ["compile_failed"] * 3
    assert "Application type mismatch" in outcome.unfrozen["V-3"].explanation
    assert outcome.unfrozen["V-4"].undecided_reason == "tool_failure"
    assert "missing" in outcome.unfrozen["V-4"].explanation and outcome.row("V-4").tries == ()
    assert outcome.status["terminal_status"] == "COMPLETED_WITH_GAPS"
    assert all(outcome.row(name).cost.container_ms > 0 for name in ("V-1", "V-2", "V-3"))
