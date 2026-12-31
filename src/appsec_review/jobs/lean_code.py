"""The code of a Lean job as part of its input identity, so that a resumed run does not keep a result that
older code made.

The general rule for resuming a run compares a job's target, settings and inputs, but not its code. A Lean
result can dismiss a finding. If the rule behind it is corrected, the job has to run again.

The identity of a job covers

- the Python files of its folder and all project code they import, directly or through other files, also from
  the folders of other jobs;
- the other files in the Lean folders among these, such as headers, Lean modules and the scripts that run in a
  container;
- the files below ``data/lean`` that the Lean code names, and the Lean schemas if it names one;
- what the job's model workers are told, and the form of their answers.

``GENERAL_CODE`` is left out: every job of the application uses it, and none repeats because of it.
"""
from __future__ import annotations

from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass
import hashlib
import os
from pathlib import Path
import re
from typing import Any

import appsec_review
from appsec_review.application_paths import application_root
from appsec_review.guidance.fixed_text import FIXED_TEXTS_PATH, fixed_text_records, load_fixed_text
from appsec_review.guidance.workers import SPECIALIZED_WORKERS, worker_bundle, worker_root
from appsec_review.inference.response_contract import compile_response_contract
from appsec_review.storage.atomic import canonical_json_sha256, platform_file_sha256

InputIdentity = Callable[[Path | None, Path, Path], str]

LEAN_CODE = ("jobs/job_lean_", "jobs/lean_", "lean/")
GENERAL_CODE = (
    "__init__.py", "application_paths.py", "config/", "container_runtime/", "guidance/", "inference/", "interchange.py",
    "jobs/__init__.py", "jobs/artifacts.py", "observability/", "runtime/", "signing/", "storage/",
)
SCHEMAS_DIR = "docs/schemas/lean"
_DATA = re.compile(r"data/lean/[\w./-]+")
_IMPORT = re.compile(
    r"^[ \t]*(?:from[ \t]+(?P<dots>\.*)(?P<module>[\w.]*)[ \t]+import[ \t]+(?P<names>\((?:[^()#]|#.*\n)*\)|.*)"
    r"|import[ \t]+(?P<modules>.*))", re.MULTILINE)
_COMMENT = re.compile(r"#.*|[()]")
_TEXT = re.compile(r"""["']([\w./-]+)["']""")
_SCHEMA = re.compile(r"[\w./-]+\.schema\.json")


@dataclass(frozen=True, slots=True)
class _Module:
    sha256: str
    imports: frozenset[str]
    strings: frozenset[str]


_modules: dict[tuple[str, str], _Module] = {}


def _names(listed: str) -> list[str]:
    return [row.split()[0] for row in _COMMENT.sub("", listed).split(",") if row.strip()]


def _read(package: Path, name: str) -> _Module:
    """What the module file ``name`` imports, also inside its functions, and the single words and paths it quotes.

    Searching the text takes a small part of the time that parsing it does, and a key needs hundreds of files.
    """
    data = (package / name).read_bytes()
    key = name, hashlib.sha256(data).hexdigest()
    if key not in _modules:
        parents = ("appsec_review", *Path(name).parent.parts)
        text = data.decode("utf-8")
        imports: set[str] = set()
        for found in _IMPORT.finditer(text):
            if found["modules"] is not None:
                imports.update(_names(found["modules"]))
                continue
            start = parents[:len(parents) - len(found["dots"]) + 1] if found["dots"] else ()
            module = ".".join((*start, *filter(None, (found["module"],))))
            imports.update((module, *(f"{module}.{row}" for row in _names(found["names"]))))
        _modules[key] = _Module(key[1], frozenset(imports), frozenset(_TEXT.findall(text)))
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


def _used_modules(job_id: str, package: Path) -> dict[str, _Module]:
    """The modules in the folder of this job and all that they import, without the general code."""
    existing = frozenset(os.path.relpath(os.path.join(folder, name), package).replace(os.sep, "/")
                         for folder, _folders, names in os.walk(package) for name in names if name.endswith(".py"))
    waiting = [path.relative_to(package).as_posix() for path in (package / "jobs" / job_id).glob("*.py")]
    used: dict[str, _Module] = {}
    while waiting:
        name = waiting.pop()
        if name in used:
            continue
        used[name] = _read(package, name)
        waiting += (found for found in _imported(used[name], existing) if not found.startswith(GENERAL_CODE))
    return used


_State = frozenset[tuple[str, int, int, int]]


def _state(folders: set[Path]) -> _State:
    """The files below these folders with their sizes and times: enough to see that nothing was changed."""
    files: set[tuple[str, int, int, int]] = set()
    waiting = [str(folder) for folder in folders if folder.is_dir()]
    while waiting:
        with os.scandir(waiting.pop()) as entries:
            for entry in entries:
                if entry.is_dir():
                    if entry.name != "__pycache__":
                        waiting.append(entry.path)
                elif entry.is_file():
                    found = entry.stat()
                    files.add((entry.path, found.st_size, found.st_mtime_ns, found.st_ctime_ns))
    return frozenset(files)


_remembered: dict[tuple[str, Path], tuple[_State, Mapping[str, Any]]] = {}


def lean_code(job_id: str, repository_root: Path) -> Mapping[str, Any]:
    """The files that decide what this job publishes, with their digests, and what its workers are told.

    A run asks for this several times, so the last answer is kept until one of the files changes.
    """
    package = _package(job_id, repository_root)
    guidance = {worker_root(repository_root), application_root(FIXED_TEXTS_PATH)}
    state = _state({package, repository_root / "data" / "lean", repository_root / SCHEMAS_DIR,
                    *(root / name for root in guidance for name in ("pipeline", "docs/schemas"))})
    known = _remembered.get((job_id, repository_root))
    if known is None or known[0] != state:
        known = state, _lean_code(job_id, repository_root, package)
        _remembered[job_id, repository_root] = known
    return known[1]


def _lean_code(job_id: str, repository_root: Path, package: Path) -> Mapping[str, Any]:
    used = _used_modules(job_id, package)
    lean = [name for name in used if name.startswith(LEAN_CODE)]
    others = {f"src/appsec_review/{path.relative_to(package).as_posix()}": path
              for folder in {Path(name).parent for name in lean} - {Path("jobs")} for path in _beside(package / folder)}
    strings = frozenset().union(*(used[name].strings for name in lean))
    places = {text for text in strings if _DATA.fullmatch(text)}
    if any(_SCHEMA.fullmatch(text) for text in strings):
        places.add(SCHEMAS_DIR)
    named: list[Path] = []
    for place in (repository_root / text for text in places):
        named += _files_below(place) if place.is_dir() else [place]
    others |= {path.relative_to(repository_root).as_posix(): path for path in named if path.is_file()}
    return {"files": {f"src/appsec_review/{name}": module.sha256 for name, module in used.items()}
            | {name: platform_file_sha256(path) for name, path in others.items()},
            "workers": _workers(job_id, strings, repository_root)}


def lean_code_identity(job_id: str, *others: InputIdentity) -> InputIdentity:
    """The input identity of a Lean job: its code, and what ``others`` say about its other inputs."""
    def identity(target: Path | None, run_root: Path, repository_root: Path) -> str:
        return canonical_json_sha256({"code": lean_code(job_id, Path(repository_root)),
                                      "others": [other(target, run_root, repository_root) for other in others]})

    return identity


__all__ = ["GENERAL_CODE", "LEAN_CODE", "InputIdentity", "lean_code", "lean_code_identity"]
