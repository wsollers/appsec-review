"""Models that call functions outside them get the answers a case lists, in the Lean container."""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

from appsec_review.lean.compare.answers import KEPT, OPAQUE, Answer, At, Int, New, Null, Read, Write, words
from appsec_review.lean.compare.inputs import Buffer, Case
from appsec_review.lean.contracts import LEAN_IMAGE_TAG_DEFAULT
from appsec_review.lean.extract.library import LeanBuild
from appsec_review.lean.runner import LeanContainerRunner

ROOT = Path(__file__).resolve().parents[3]

PROGRAM = """
import CxxModel.Answers
open CxxModel

def s : Site := ⟨"made", 0⟩

/-- fill(p, 4); return *p; -/
def fill (ext : Ext) (p : Ptr) : M Val := do
  ext.unit "fill" [.ptr p, .int 32 4#32] s
  pure (.int _ (← loadInt 1 p 1 s))

/-- int *q = make(); int v = *q; drop(q); return v; -/
def make (ext : Ext) : M Val := do
  let q ← ext.ptr "make" [] s
  let v ← loadInt 4 q 4 s
  ext.unit "drop" [.ptr q] s
  pure (.int _ v)

/-- char name[2]; name[0] = 'A'; end(name); return *getenv(name); -/
def look (ext : Ext) : M Val := withFrame do
  let name ← alloca 2 1
  storeInt 1 name 65#8 1 s
  ext.unit "end" [.ptr name] s
  let q ← ext.ptr "getenv" [.ptr name] s
  pure (.int _ (← loadInt 1 q 1 s))

/-- auto [at, set] = find(p); return set ? *at : 0; -/
def find (ext : Ext) (p : Ptr) : M Val := do
  let (at', set) ← ext.pair Val.ptr? (Val.int? 8) "find" [.ptr p] s
  if set == 1#8 then pure (.int _ (← loadInt 1 at' 1 s)) else pure (.int 8 0#8)

def table (ext : Ext) : Nat → List Val → M (List Val)
  | 0, [.ptr p] => do pure [← fill ext p]
  | 1, [] => do pure [← make ext]
  | 2, [] => do pure [← look ext]
  | 3, [.ptr p] => do pure [← find ext p]
  | _, _ => M.stuck "no such function" default

def main (args : List String) : IO UInt32 := Answers.main table [] [] 1048576 args
"""
FILL, MAKE, LOOK, FIND = range(4)
UNSET = (None, None, None, None)


def filled(data, end="r", symbol="fill", arguments="pi", **more) -> Answer:
    return Answer(symbol, arguments, "", end, writes=(Write(At("a", 0), data),), **more)


def looked(value, *new) -> tuple[Answer, ...]:
    end = Answer("end", "p", writes=(Write(At("a", 0, 1), (0,)),))
    return end, Answer("getenv", "p", "p", values=(value,), new=new, reads=(Read(At("a", 0), 2),))


def pair(*values) -> tuple[Answer]:
    return (Answer("find", "p", "pc", values=values),)


MADE = Answer("make", "", "p", values=(At("o", 0),), new=(New("m", (7, 0, 0, 0)),))
DROPPED = Answer("drop", "p", released=(At("a", 0),))

#: The function, its answers, and how the last line of its case has to begin.
CASES = {
    "filled": (FILL, (filled((1, 2, 3, 4)),), "ok"),
    "unset": (FILL, (filled((None, 2, 3, 4)),), "ub uninitRead"),
    "library": (FILL, (filled((OPAQUE, 2, 3, 4)),), "stuck"),
    "kept": (FILL, (filled((KEPT, 2, 3, 4)),), "ok i 9 "),
    "keptunset": (FILL, (filled((KEPT, 2, 3, 4)),), "stuck"),
    "toolong": (FILL, (filled((1, 2, 3, 4, 5)),), "stuck"),
    "needs": (FILL, (filled((1,), reads=(Read(At("a", 0), 4),)),), "ub uninitRead"),
    "other": (FILL, (filled((1,), symbol="empty"),), "aborted call:fill"),
    "types": (FILL, (filled((1,), arguments="pl"),), "aborted call:fill"),
    "missing": (FILL, (), "aborted call:fill"),
    "ends": (FILL, (filled((1,), end="e"),), "aborted fill"),
    "throws": (FILL, (filled((1,), end="t:std::bad_alloc"),), "threw std::bad_alloc"),
    "made": (MAKE, (MADE, DROPPED), "ok"),
    "undropped": (MAKE, (MADE, Answer("drop", "p")), "ok"),
    "inner": (MAKE, (MADE, Answer("drop", "p", released=(At("a", 0, 1),))), "stuck"),
    "found": (LOOK, looked(At("o", 0), New("l", (66, 0), 1)), "ok"),
    "absent": (LOOK, looked(Null()), "ub nullDeref"),
    "number": (LOOK, looked(Int(1)), "stuck"),
    "pair": (FIND, pair(At("a", 0, 2), Int(1)), "ok i 5 "),
    "pairnull": (FIND, pair(Null(), Int(0)), "ok i 0 "),
    "half": (FIND, pair(Null()), "stuck"),
}


@pytest.fixture(scope="module")
def lines(tmp_path_factory: pytest.TempPathFactory) -> dict[str, str]:
    docker = shutil.which("docker")
    if docker is None:
        pytest.skip("docker is not on this machine")
    if not subprocess.run(
        [docker, "image", "ls", "-q", LEAN_IMAGE_TAG_DEFAULT], capture_output=True, check=False
    ).stdout:
        pytest.skip(f"the image {LEAN_IMAGE_TAG_DEFAULT} is not on this machine")
    if not (ROOT / "deploy/dagster/host-pins.toml").is_file():
        pytest.skip("this checkout has no deploy/dagster/host-pins.toml, which pins the images")
    folder = tmp_path_factory.mktemp("answers")
    build = LeanBuild(LeanContainerRunner(repository_root=ROOT, run_root=folder), folder / "lean")
    build.add({"Made": PROGRAM})
    assert build.compile(["Made"]) == {}
    rows = []
    for name, (fn, answers, _) in CASES.items():
        before = (9, *UNSET[1:]) if name == "kept" else (None, None, 5, None) if fn == FIND else UNSET
        case = Case([Buffer("malloc", 16, before)], [("p", 0, 0)]) if fn in (FILL, FIND) else Case([], [])
        rows.append(" ".join([case.line(name, fn), *words(answers)]))
    (build.folder / "cases.txt").write_text("\n".join(rows) + "\n")
    done = build.run(["/bin/bash", "-c", "/opt/lean/bin/lean $LEAN_FLAGS --run Made.lean cases.txt out.txt"])
    assert os.path.isfile(build.folder / "out.txt"), done.stdout + done.stderr
    return dict(line.split(" ", 1) for line in (build.folder / "out.txt").read_text().splitlines())


@pytest.mark.time_budget(900, reason="compiles the Lean support library")
@pytest.mark.parametrize("name", CASES)
def test_a_model_gets_the_answers_of_its_case(name: str, lines: dict[str, str]) -> None:
    assert lines[name].startswith(CASES[name][2]), lines[name]
