"""The code of a Lean job as part of its input identity, so that a resumed run does not keep a result that
older code made.

The general rule for resuming a run compares a job's target, settings and inputs, but not its code. A Lean
result can dismiss a finding. If the rule behind it is corrected, the job has to run again.

The identity of a job covers

- the Python files of its folder and all project code they import, directly or through other files. A file in
  the folder of a job that is not a Lean job counts, but what it imports in turn does not;
- the other files in the Lean folders among these, such as headers, Lean modules and the scripts that run in a
  container;
- the schemas and the files below ``data/lean`` that the Lean code names;
- what the job's model workers are told, and the form of their answers.

``GENERAL_CODE`` is left out: every job of the application uses it, and none repeats because of it.
"""
from __future__ import annotations

import ast
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass
from pathlib import Path
import re
from typing import Any

import appsec_review
from appsec_review.application_paths import application_root
from appsec_review.guidance.fixed_text import FIXED_TEXTS_PATH, fixed_text_records, load_fixed_text
from appsec_review.guidance.workers import SPECIALIZED_WORKERS, worker_bundle
from appsec_review.inference.response_contract import compile_response_contract
from appsec_review.storage.atomic import canonical_json_sha256, platform_file_sha256

InputIdentity = Callable[[Path | None, Path, Path], str]

LEAN_CODE = ("jobs/job_lean_", "jobs/lean_", "lean/")
JOB_FOLDERS = "jobs/job_"
GENERAL_CODE = (
    "__init__.py", "application_paths.py", "config/", "container_runtime/", "guidance/", "inference/", "interchange.py",
    "jobs/__init__.py", "jobs/artifacts.py", "observability/", "runtime/", "signing/", "storage/",
)
SCHEMAS_DIR = "docs/schemas/lean"
_SCHEMA = re.compile(r"[\w.-]+\.schema\.json")
_DATA = re.compile(r"data/lean/[\w./-]+")


@dataclass(frozen=True, slots=True)
class _Module:
    imports: frozenset[str]
    strings: frozenset[str]


_modules: dict[tuple[str, str], _Module] = {}


def _read(package: Path, name: str) -> _Module:
    """What the module file ``name`` imports, also inside its functions, and the texts written in it."""
    path = package / name
    key = name, platform_file_sha256(path)
    if key not in _modules:
        parents = ("appsec_review", *Path(name).parent.parts)
        imports, strings = set(), set()
        for node in ast.walk(ast.parse(path.read_bytes())):
            if isinstance(node, ast.Import):
                imports.update(row.name for row in node.names)
            elif isinstance(node, ast.ImportFrom):
                start = parents[:len(parents) - node.level + 1] if node.level else ()
                module = ".".join((*start, *filter(None, (node.module,))))
                imports.update((module, *(f"{module}.{row.name}" for row in node.names)))
            elif isinstance(node, ast.Constant) and isinstance(node.value, str):
                strings.add(node.value)
        _modules[key] = _Module(frozenset(imports), frozenset(strings))
    return _modules[key]


def _imported(module: _Module, existing: frozenset[str]) -> set[str]:
    """The files among ``existing`` that run when these imports do, including the packages around them."""
    names = {name.split(".", 1)[1] for name in module.imports if name.startswith("appsec_review.")}
    while around := {name.rpartition(".")[0] for name in names} - names - {""}:
        names |= around
    places = {name.replace(".", "/") for name in names}
    return existing & {f"{place}{end}" for place in places for end in (".py", "/__init__.py")}


def _files_below(folder: Path) -> Iterator[Path]:
    return (path for path in folder.rglob("*") if path.is_file() and "__pycache__" not in path.parts)


def _beside(folder: Path) -> Iterator[Path]:
    """The files of a package that are not its modules, and its folders that are not packages."""
    for path in folder.iterdir():
        if path.is_dir():
            if path.name != "__pycache__" and not (path / "__init__.py").is_file():
                yield from _files_below(path)
        elif path.suffix != ".py":
            yield path


def _package(job_id: str, repository_root: Path) -> Path:
    found = repository_root / "src" / "appsec_review"
    return found if (found / "jobs" / job_id / "job.py").is_file() else Path(appsec_review.__file__).parent


def _workers(job_id: str, strings: frozenset[str], repository_root: Path) -> dict[str, Any]:
    """What the workers are told that this job or the Lean code it uses asks."""
    texts = application_root(FIXED_TEXTS_PATH)
    return {name: {
        "guidance": worker_bundle(repository_root, name)["sha256"],
        "answer": compile_response_contract(worker.response, role=worker.role),
        "fixed_texts": {text: load_fixed_text(texts, text, role=worker.role).sha256
                        for text, record in fixed_text_records(texts).items() if record["role"] == worker.role},
    } for name, worker in SPECIALIZED_WORKERS.items()
        if worker.job.startswith("job_lean_") and (worker.job == job_id or name in strings)}


def lean_code(job_id: str, repository_root: Path) -> Mapping[str, Any]:
    """The files that decide what this job publishes, with their digests, and what its workers are told."""
    package = _package(job_id, repository_root)
    existing = frozenset(path.relative_to(package).as_posix() for path in package.rglob("*.py"))
    waiting = [path.relative_to(package).as_posix() for path in (package / "jobs" / job_id).glob("*.py")]
    used: dict[str, _Module] = {}
    while waiting:
        name = waiting.pop()
        if name in used:
            continue
        used[name] = _read(package, name)
        if name.startswith(LEAN_CODE) or not name.startswith(JOB_FOLDERS):
            waiting += (found for found in _imported(used[name], existing) if not found.startswith(GENERAL_CODE))
    lean = [name for name in used if name.startswith(LEAN_CODE)]
    files = {f"src/appsec_review/{name}": package / name for name in used}
    files |= {f"src/appsec_review/{path.relative_to(package).as_posix()}": path
              for folder in {Path(name).parent for name in lean} - {Path("jobs")} for path in _beside(package / folder)}
    strings = frozenset().union(*(used[name].strings for name in lean))
    named = [repository_root / SCHEMAS_DIR / text for text in strings if _SCHEMA.fullmatch(text)]
    for place in (repository_root / text for text in strings if _DATA.fullmatch(text)):
        named += _files_below(place) if place.is_dir() else [place]
    files |= {path.relative_to(repository_root).as_posix(): path for path in named if path.is_file()}
    return {"files": {name: platform_file_sha256(path) for name, path in files.items()},
            "workers": _workers(job_id, strings, repository_root)}


def lean_code_identity(job_id: str, *others: InputIdentity) -> InputIdentity:
    """The input identity of a Lean job: its code, and what ``others`` say about its other inputs."""
    def identity(target: Path | None, run_root: Path, repository_root: Path) -> str:
        return canonical_json_sha256({"code": lean_code(job_id, Path(repository_root)),
                                      "others": [other(target, run_root, repository_root) for other in others]})

    return identity


__all__ = ["GENERAL_CODE", "LEAN_CODE", "InputIdentity", "lean_code", "lean_code_identity"]
