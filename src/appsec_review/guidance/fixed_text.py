"""Text that is the same in every question of one worker, for the system part of a model request.

The closed list ``pipeline/guidance/fixed-texts.json`` names each text, the role that may use it and
its files. A request names the text and never carries its own: the content comes from whole files of
this repository, so target code, claims and model answers have no way in.
"""
from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path, PurePosixPath
from typing import Any, Mapping

from .compose import _read, _require, text_sha256
from .skills import RUNTIME_SKILLS_DIRECTORY, load_runtime_skill

FIXED_TEXTS_PATH = "pipeline/guidance/fixed-texts.json"
FIXED_TEXTS_SCHEMA = "appsec-review/fixed-texts/1"
_SOURCES = tuple(map(PurePosixPath, ("pipeline/prompt-fragments", RUNTIME_SKILLS_DIRECTORY, "src/appsec_review")))
_INTRODUCTION = "The files below belong to this application. A line with a file's path comes before each of them."


@dataclass(frozen=True, slots=True)
class FixedText:
    files: tuple[Mapping[str, str], ...]  # path and sha256, in the order of the list
    sha256: str
    text: str


def fixed_text_records(repository_root: Path) -> dict[str, dict[str, Any]]:
    """The validated list. Every file it names must be inside one of the sources above."""
    document = json.loads(_read(Path(repository_root), FIXED_TEXTS_PATH, "fixed text list"))
    _require(isinstance(document, Mapping) and set(document) == {"schema", "texts"}
             and document["schema"] == FIXED_TEXTS_SCHEMA and isinstance(document["texts"], Mapping),
             "unsupported fixed text list")
    records: dict[str, dict[str, Any]] = {}
    for name, record in document["texts"].items():
        _require(isinstance(record, Mapping) and set(record) == {"role", "files"}
                 and isinstance(record["role"], str) and isinstance(record["files"], list)
                 and bool(record["files"]) and all(isinstance(path, str) for path in record["files"])
                 and len(set(record["files"])) == len(record["files"]), f"fixed text record is invalid: {name}")
        for relative in record["files"]:
            path = PurePosixPath(relative)
            _require(path.as_posix() == relative and ".." not in path.parts
                     and any(source in path.parents for source in _SOURCES),
                     f"fixed text {name} names a file outside its sources: {relative}")
        records[name] = {"role": record["role"], "files": tuple(record["files"])}
    return records


def load_fixed_text(repository_root: Path, name: str, *, role: str) -> FixedText:
    """Read one listed text for the only role that may use it."""
    from .workers import SPECIALIZED_WORKERS

    root = Path(repository_root)
    record = fixed_text_records(root).get(name)
    _require(record is not None, f"fixed text is not listed: {name}")
    _require(record["role"] == role, f"fixed text {name} is not allowed for role {role}")
    job = next((worker.job for worker in SPECIALIZED_WORKERS.values() if worker.role == role), None)
    _require(job is not None, f"fixed text {name} names a role without a worker: {role}")
    files, parts = [], [_INTRODUCTION]
    for relative in record["files"]:
        path = PurePosixPath(relative)
        if PurePosixPath(RUNTIME_SKILLS_DIRECTORY) in path.parents:
            skill = load_runtime_skill(root, path.parent.name, job_id=job, fallback_to_package=False)
            _require(skill.path == relative, f"fixed text {name} names a file that is no runtime skill: {relative}")
            content = skill.text
        else:
            content = _read(root, relative, f"fixed text {name}")
        files.append({"path": relative, "sha256": text_sha256(content)})
        parts.append(f"===== {relative} =====\n{content}")
    text = "\n\n".join(part.rstrip("\n") for part in parts)
    return FixedText(tuple(files), text_sha256(text), text)


__all__ = ["FIXED_TEXTS_PATH", "FIXED_TEXTS_SCHEMA", "FixedText", "fixed_text_records", "load_fixed_text"]
