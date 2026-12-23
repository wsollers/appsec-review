"""ESBMC 8.9 output recorded for a few small sources, and an executor that replays it.

``python -m tests.unit.job_esbmc_analysis.support`` records it again with the local image. Do that
when the harness, the options or the ESBMC version change what a check prints.
"""
from __future__ import annotations

import json
from pathlib import Path
import re
from types import SimpleNamespace
from typing import Any

from appsec_review.config.esbmc import EsbmcSettings
from appsec_review.container_runtime.executor import ExecutionResult
from appsec_review.jobs.cpp_index_scopes import IndexScope
from appsec_review.jobs.job_esbmc_analysis.analysis import EsbmcAnalysis
from appsec_review.storage import file_sha256, run_artifact

RECORDED = Path(__file__).parent / "recorded"
IMAGE = "sha256:" + "e" * 64
#: Lines inside each recorded function, where a scanner finding would point.
LINES = {"f": ("main.c", 2), "read_at": ("unit.c", 9), "read_at_fixed": ("unit.c", 16), "set_tag": ("unit.c", 22),
         "find_marker": ("unit.c", 29), "mix": ("unit.c", 38), "pick": ("unit.c", 47),
         "push": ("unit.cpp", 10), "last": ("unit.cpp", 19), "at": ("unit.cpp", 24),
         "last_byte": ("outside.cpp", 5), "scaled": ("outside.cpp", 10)}


def settings(**overrides: Any) -> EsbmcSettings:
    return EsbmcSettings(**{"input_limits": (4, 16), "unwind_limits": (6, 20), **overrides})


def seed(function: str) -> dict[str, Any]:
    name, line = LINES[function]
    return {"path": name, "start_line": line, "end_line": line, "rank": 0,
            "observation_ids": ["asr:tool_observation:" + "a" * 64]}


def unit_fixture(tmp_path: Path, name: str):
    """One accepted translation unit, as the C++ build job publishes it."""
    run = tmp_path / "run"
    case = run / "data/cpp/projects/case"
    source = case / "source" / name
    source.parent.mkdir(parents=True)
    source.write_bytes((RECORDED / name).read_bytes())
    accepted = {"target_path": f"native/{name}", "scratch_path": f"source/{name}", "sha256": file_sha256(source)}
    compiler = "clang++" if name.endswith("pp") else "clang"
    row = {"file": f"/target/source/{name}",
           "arguments": [compiler, "-c", f"/target/source/{name}", "-o", "old.o"]}
    database = case / "build/compile_commands.json"
    database.parent.mkdir()
    database.write_text(json.dumps([row]))
    scope = IndexScope("scope", "case", "native", "native", "f" * 64, case, (accepted,),
                       ({"target_path": f"native/{name}", "arguments": row["arguments"]},),
                       run_artifact(run, database), {name: accepted})
    job = SimpleNamespace(run_root=run, repository_root=Path(__file__).resolve().parents[3],
                          attempt_root=run / "attempt", config=SimpleNamespace(settings={}))
    return scope, row, SimpleNamespace(job=job)


def _unit_text(request: Any) -> str:
    [unit] = [mount.source for mount in request.extra_mounts
              if mount.target.startswith("/inputs/") and mount.target != "/inputs/compat.h"]
    return Path(unit).read_text("utf-8")


def call_key(request: Any) -> str:
    """Name a container call by what it asks: the listing it wants, or the function and limits it checks."""
    text, argv = _unit_text(request), request.argv
    name = re.search(r'#include "/target/source/(.+?)"', text)
    assert name is not None
    if "--symbol-table-only" in argv or "--goto-functions-only" in argv:
        return f"{name[1]} {'symbols' if '--symbol-table-only' in argv else 'goto'}"
    call = re.search(r"^  (?:try \{ )?(?:self->|::)?(?:\w+::)*(\w+)\(.*\);(?: \})?\n(?:  catch .*\n)?"
                     r"  __ESBMC_assert\(0, \"appsec_esbmc: harness end", text, re.M)
    assert call is not None
    state = " constructed" if "new signature::self" in text else ""
    kind = "coverage" if "--branch-coverage-claims" in argv else "check"
    return f"{kind} {call[1]}{state} {argv[argv.index('--unwind') + 1]}"


class ReplayExecutor:
    """Answers each call with recorded output, or with an override given as (exit code, text)."""

    def __init__(self, run: Path, overrides: dict[str, tuple[int, str]] | None = None, *, image: str = IMAGE):
        self.run, self.image = run, image
        self.keys: list[str] = []
        self.sources: dict[str, str] = {}
        self.answers = {**json.loads((RECORDED / "outputs.json").read_bytes()), **(overrides or {})}

    def execute(self, request: Any) -> ExecutionResult:
        key = call_key(request)
        self.keys.append(key)
        self.sources[key] = _unit_text(request)
        code, text = self.answers[key]
        stdout, stderr, receipt = (request.scratch_root / name
                                   for name in ("stdout.bin", "stderr.bin", "execution.json"))
        stdout.write_text("ESBMC version 8.9.0 64-bit x86_64 linux\n")
        stderr.write_text(text)
        receipt.write_text(json.dumps({"argv": list(request.argv), "exit_code": code}))
        return ExecutionResult(
            "appsec-review/container-execution/1", "tool-esbmc", "fixture", self.image, self.image, "argv", (), {},
            "start", "end", code, False, False, False, False,
            *(path.relative_to(self.run).as_posix() for path in (stdout, stderr, receipt)))


def check(tmp_path: Path, *functions: str, overrides: dict[str, tuple[int, str]] | None = None, **limits: Any):
    """Run the engine over the recorded unit that holds ``functions``."""
    scope, row, unit = unit_fixture(tmp_path, LINES[functions[0]][0])
    executor = ReplayExecutor(unit.job.run_root, overrides)
    engine = EsbmcAnalysis(unit, settings(**limits), executor_factory=lambda *_: executor)
    return engine.translation_unit(scope, row, [seed(item) for item in functions], scope.case_root), executor


#: Solver progress, most of what a check prints. The parser reads none of it.
_PROGRESS = re.compile(r"^(?:Slicing time|Encoding |Solving |Runtime decision|Unwinding loop|Generated \d|-{52}"
                       r"|WARNING: no definition for external symbol).*\n", re.M)


def _trimmed(key: str, text: str) -> str:
    """Drop solver progress, and the library's own entries from the two listings."""
    if key.endswith(" symbols"):
        blocks = re.split(r"(?=^Symbol\.+: )", text, flags=re.M)
        own = re.compile(r"unit\.c|main\.c|Window|@scale$|@F@(?:%s|use|lookup)\b" % "|".join(LINES))
        keep = [block for block in blocks if own.search(block.split("\n", 1)[0])]
        return "".join(re.sub(r"^Value\.*:.*?(?=^\w[\w ]*\.+:)", "", block, flags=re.M | re.S) for block in keep)
    if key.endswith(" goto"):
        bar = "^" * 44
        return "".join(f"{bar}\n{part.strip(chr(10))}\n" for part in text.split(bar)
                       if "/target/source/" in part and "\n__ESBMC_main (" not in part)
    return _PROGRESS.sub("", text)


def record(tmp_path: Path) -> None:
    from appsec_review.container_runtime.catalog import load_catalog
    from appsec_review.container_runtime.executor import ContainerExecutor
    answers: dict[str, list[Any]] = {}
    for name in ("main.c", "unit.c", "unit.cpp", "outside.cpp"):
        scope, row, unit = unit_fixture(tmp_path / name.replace(".", "-"), name)
        root = unit.job.repository_root
        real = ContainerExecutor(load_catalog(root), unit.job.run_root)

        class Recorder:
            def execute(self, request: Any) -> ExecutionResult:
                result = real.execute(request)
                key = call_key(request)
                text = (unit.job.run_root / result.stderr_path).read_text("utf-8")
                answers[key] = [result.exit_code, _trimmed(key, text)]
                return result

        engine = EsbmcAnalysis(unit, settings(), executor_factory=lambda *_: Recorder())
        found = [item for item, (file, _) in LINES.items() if file == name]
        for result in engine.translation_unit(scope, row, [seed(item) for item in found], scope.case_root):
            print(result["function"], result["judgment"], result["gaps"], result["bounds"], result["branch_coverage"])
    (RECORDED / "outputs.json").write_text(json.dumps(answers, indent=1, sort_keys=True) + "\n", "utf-8")


if __name__ == "__main__":
    import tempfile
    with tempfile.TemporaryDirectory(dir=Path(__file__).resolve().parents[3] / "test/tmp") as directory:
        record(Path(directory))
