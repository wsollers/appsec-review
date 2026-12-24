"""Made-up answers for functions that no test may call fit their descriptions, in the Lean container."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from appsec_review.lean.compare.answers import Answer, Int, Null, read_answers, words
from appsec_review.lean.compare.descriptions import lean_module, module_name
from appsec_review.lean.compare.inputs import Buffer, Case
from appsec_review.lean.contracts import LEAN_IMAGE_TAG_DEFAULT
from appsec_review.lean.determination.helper_module import every_module
from appsec_review.lean.determination.outside import Outside, Signature
from appsec_review.lean.extract.library import LeanBuild
from appsec_review.lean.runner import LeanContainerRunner

ROOT = Path(__file__).resolve().parents[3]
COUNT = 120


def text(value: str, size: int = 0) -> Buffer:
    data = list(value.encode()) + [0]
    return Buffer("malloc", 16, data + [None] * (size - len(data)))


def number(value: int) -> tuple[str, int, int]:
    return "i", value % 2**64, 0


#: One call that each description covers: the compiled type of the call, the buffers and the arguments.
#: A string is a pointer to the buffer with that number.
CALLS = {
    "clock": ("i64 ()", [], []),
    "close": ("i32 (i32)", [], [number(3)]),
    "fcntl": ("i32 (i32, i32, i32)", [], [number(3), number(4), number(2048)]),
    "fopen": ("ptr (ptr, ptr)", [text("name"), text("rb")], ["0", "1"]),
    "fork": ("i32 ()", [], []),
    "fstat": ("i32 (i32, ptr)", [Buffer("malloc", 16, [None] * 144)], [number(3), "0"]),
    "inet_ntop": (
        "ptr (i32, ptr, ptr, i32)",
        [Buffer("malloc", 16, [127, 0, 0, 1]), Buffer("malloc", 16, [None] * 16)],
        [number(2), "0", "1", number(16)],
    ),
    "poll": ("i32 (ptr, i64, i32)", [Buffer("malloc", 16, [3, 0, 0, 0, 1, 0, None, None])], ["0", number(1), number(0)]),
    "pthread_mutex_lock": ("i32 (ptr)", [Buffer("malloc", 16, [0] * 40)], ["0"]),
    "read": ("i64 (i32, ptr, i64)", [Buffer("malloc", 16, [None] * 24)], [number(3), "0", number(20)]),
    "realpath": ("ptr (ptr, ptr)", [text("name"), Buffer("malloc", 16, [None] * 4096)], ["0", "1"]),
    "send": ("i64 (i32, ptr, i64, i32)", [text("text")], [number(3), "0", number(4), number(0)]),
    "__isoc23_strtol": (
        "i64 (ptr, ptr, i32)",
        [text("12x"), Buffer("malloc", 16, [None] * 8)],
        ["0", "1", number(10)],
    ),
    "system": ("i32 (ptr)", [text("true")], ["0"]),
    "time": ("i64 (ptr)", [Buffer("malloc", 16, [None] * 8)], ["0"]),
    "waitpid": ("i32 (i32, ptr, i32)", [Buffer("malloc", 16, [None] * 4)], [number(9), "0", number(0)]),
    "__errno_location": ("ptr ()", [], []),
}
#: These two are called together with ``fopen``.
MORE = {"fread": "i64 (ptr, i64, i64, ptr)", "fclose": "i32 (ptr)"}
WIDTHS = {"i8": 8, "i16": 16, "i32": 32, "i64": 64}

FILE = """
/-- FILE *f = fopen(p, q); if (!f) return -1; size_t n = fread(p, 1, 4, f); fclose(f); return n; -/
def file (ext : Ext) (p q : Ptr) : M (List Val) := do
  let f ← ext.ptr "fopen" [.ptr p, .ptr q] s
  if f = .null then return [.int 64 (-1)]
  let n ← ext.int 64 "fread" [.ptr p, .int 64 1, .int 64 4, .ptr f] s
  ext.unit "fclose" [.ptr f] s
  pure [.int 64 n]
"""


def program(names: list[str]) -> str:
    imports = [module_name(n) for n in range(len(names))]
    out = ["import CxxModel.Choose", *(f"import {m}" for m in imports), "open CxxModel", "",
           'def s : Site := \u27e8"made", 0\u27e9', FILE, "def table (ext : Ext) : Nat \u2192 List Val \u2192 M (List Val)"]
    for n, name in enumerate(CALLS):
        types = CALLS[name][0].partition("(")[2][:-1].split(", ")
        types = [t for t in types if t]
        taken = ", ".join(f".ptr x{i}" if t == "ptr" else f".int _ x{i}" for i, t in enumerate(types))
        given = ", ".join(f".ptr x{i}" if t == "ptr" else f".int {WIDTHS[t]} (x{i}.setWidth {WIDTHS[t]})"
                          for i, t in enumerate(types))
        out.append(f'  | {n}, [{taken}] => do let _ \u2190 ext.call "{name}" [{given}] s; pure []')
    out += [f"  | {len(CALLS)}, [.ptr p, .ptr q] => file ext p q", '  | _, _ => M.stuck "no such function" default', "",
            f"def rules := [{', '.join(f'{m}.rule' for m in imports)}]", "",
            "def main (args : List String) : IO UInt32 :=",
            "  if args.length == 2 then Choose.main table rules [] 1048576 (fun _ => []) args",
            "  else Answers.main table (rules.map (\u00b7.description)) [] 1048576 args", ""]
    return "\n".join(out)


@pytest.fixture(scope="module")
def chosen(tmp_path_factory: pytest.TempPathFactory) -> tuple[dict[str, list[tuple[Answer, ...]]], dict[str, str]]:
    """The answers of every case by function, and what the replay of each case printed."""
    docker = shutil.which("docker")
    if docker is None:
        pytest.skip("docker is not on this machine")
    if not subprocess.run(
        [docker, "image", "ls", "-q", LEAN_IMAGE_TAG_DEFAULT], capture_output=True, check=False
    ).stdout:
        pytest.skip(f"the image {LEAN_IMAGE_TAG_DEFAULT} is not on this machine")
    if not (ROOT / "deploy/dagster/host-pins.toml").is_file():
        pytest.skip("this checkout has no deploy/dagster/host-pins.toml, which pins the images")
    library = json.loads((ROOT / "data/lean/libraries/glibc-2.39.json").read_text())
    texts = {row["symbol"]: entry["lean_expr"] for entry in library["functions"] for row in entry["symbols"]}
    kinds = {**{name: call[0] for name, call in CALLS.items()}, **MORE}
    described = [Outside.read(f"external:{name}", Signature.of(name, kind), (), texts[name]).with_errno()
                 for name, kind in kinds.items()]
    folder = tmp_path_factory.mktemp("choose")
    build = LeanBuild(LeanContainerRunner(repository_root=ROOT, run_root=folder), folder / "lean")
    modules = {module_name(n): lean_module(n, d) for n, d in enumerate(described)}
    build.add({**dict(every_module()), **modules, "Made": program(list(kinds))})
    assert build.compile(["Made"]) == {}

    errno = Buffer("g:(errno)", 4, [7, 0, 0, 0])
    lines = {}
    for fn, (name, (_, buffers, args)) in enumerate(CALLS.items()):
        given = [("p", int(a), 0) if isinstance(a, str) else a for a in args]
        lines |= {f"{name}.{i}": Case([*buffers, errno], given).line(f"{name}.{i}", fn) for i in range(COUNT)}
    opened = Case([text("name"), text("rb"), errno], [("p", 0, 0), ("p", 1, 0)])
    lines |= {f"file.{i}": opened.line(f"file.{i}", len(CALLS)) for i in range(COUNT)}

    def run(rows: list[str], *more: str) -> list[str]:
        (build.folder / "cases.txt").write_text("\n".join(rows) + "\n")
        words = " ".join(["cases.txt", "out.txt", *more])
        done = build.run(["/bin/bash", "-c", f"/opt/lean/bin/lean $LEAN_FLAGS --run Made.lean {words}"])
        assert os.path.isfile(build.folder / "out.txt"), done.stdout + done.stderr
        return (build.folder / "out.txt").read_text().splitlines()

    answers: dict[str, list[tuple[Answer, ...]]] = {}
    rows = []
    for line in run([*lines.values()]):
        case, _, found = line.partition(" ")
        assert case in lines, line
        answers.setdefault(case.rpartition(".")[0], []).append(read_answers(found))
        rows.append(" ".join([lines[case], *words(answers[case.rpartition(".")[0]][-1])]))
    (build.folder / "out.txt").unlink()
    return answers, dict(line.split(" ", 1) for line in run(rows, "check"))


@pytest.mark.time_budget(900, reason="compiles the Lean support library")
@pytest.mark.parametrize("name", [*CALLS, "file"])
def test_every_answer_fits_its_description(name: str, chosen) -> None:
    answers, printed = chosen
    assert len(answers[name]) == COUNT
    for i, given in enumerate(answers[name]):
        assert given
        for n in range(len(given)):
            verdicts = [v for k, v in printed.items() if k == f"{name}.{i}@{n}!"]
            assert verdicts and all(v.partition(" ")[2] == "kept" for v in verdicts), (given[n], verdicts)


@pytest.mark.parametrize("name", ["close", "fopen", "fstat", "poll", "read", "realpath", "send", "waitpid"])
def test_calls_succeed_and_fail(name: str, chosen) -> None:
    values = [given[0].values for given in chosen[0][name] if given[0].values]
    failed = [v for v in values if v[0] in (Null(), Int(2**32 - 1), Int(2**64 - 1))]
    assert 3 <= len(failed) <= len(values) - 3, values


def test_a_call_can_end_the_program_or_change_errno(chosen) -> None:
    assert {given[0].end for given in chosen[0]["send"]} == {"r", "e"}
    assert any(given[0].writes for given in chosen[0]["send"])


def test_a_read_fills_part_of_its_buffer(chosen) -> None:
    filled = {len(w.data) for given in chosen[0]["read"] for w in given[0].writes if len(w.data) != 4}
    assert len(filled) >= 3, filled


def test_a_file_is_read_and_closed(chosen) -> None:
    calls = [[a.symbol for a in given] for given in chosen[0]["file"]]
    assert ["fopen", "fread", "fclose"] in calls and ["fopen"] in calls
    closed = [given[2] for given in chosen[0]["file"] if len(given) == 3]
    assert any(a.released for a in closed)
