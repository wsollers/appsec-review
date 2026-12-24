"""What the build of a project wrote itself: sources that it generated and compiled, and headers that others include."""
from __future__ import annotations

import json
import posixpath
import re
from collections import defaultdict
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from appsec_review.jobs.cpp_index_scopes import IndexScope, project_prefix, workspace_root
from appsec_review.jobs.job_cpp_compiled_analysis.job import (
    _compile_path,
    _normalize_compile_db,
    _raw_arguments,
    _raw_compile_db,
)

BUILD = "build/"
COMMENTS = re.compile(r"//[^\n]*|/\*.*?\*/", re.S)
ONLY_A_HEADER = "it only makes a precompiled header and has no code of its own"
NO_TEXT = "the build generated and compiled this file, and its text was not kept"
NO_PLACE = "the build generated and compiled this file outside the folder of the project"
NO_COMMAND = "the build generated and compiled this file, and its command could not be repeated"
REPLACED = "the build wrote another file in its place, so the text of the target is not what was compiled"


@dataclass(frozen=True)
class BuildText:
    """The text files that the build left, and the sources among them that it compiled.

    ``place`` is the build folder as seen from the project's folder. It is None if the build ran outside of that,
    and then nothing is placed. The keys of ``files``, ``unread`` and ``headers_only`` are paths of the target.
    ``commands`` are like those of an :class:`IndexScope`. ``unread`` has a reason for each file whose code is unknown.
    ``headers_only`` has the compiled files that add no code to any program.
    """

    place: str | None
    files: Mapping[str, Path] = field(default_factory=dict)
    commands: tuple[Mapping[str, Any], ...] = ()
    unread: Mapping[str, str] = field(default_factory=dict)
    headers_only: Mapping[str, str] = field(default_factory=dict)


def is_text(path: Path) -> bool:
    with path.open("rb") as file:
        return b"\0" not in file.read(8000)


def makes_header(arguments: Sequence[str]) -> bool:
    """Whether a command writes a precompiled header instead of code."""
    return "-emit-pch" in arguments or any(
        value.endswith("-header") and (value.startswith("-x") or before == "-x")
        for before, value in zip(("", *arguments), arguments, strict=False))


def _commands_of(scope: IndexScope, names: Sequence[str]) -> dict[str, list[list[str]]]:
    """The build's own commands for these files of its folder."""
    found: dict[str, list[list[str]]] = defaultdict(list)
    for row in json.loads(_raw_compile_db(scope.case_root).read_text(encoding="utf-8")):
        name = _compile_path(row["file"], scope.case_root, scope.mapping or {}, directory=str(row.get("directory", "")))
        if name.removeprefix("/scratch/") in names:
            found[name.removeprefix("/scratch/")].append(_raw_arguments(row))
    return found


def build_text(scope: IndexScope) -> BuildText | None:
    """What the build of ``scope`` wrote, or None if the scope does not say how it was built."""
    mapping = scope.mapping
    if mapping is None:
        return None
    root, prefix = str(mapping["root"]), project_prefix(str(mapping["root"]))
    place = posixpath.relpath(workspace_root(str(mapping.get("build_dir", prefix + "build"))),
                              workspace_root(str(mapping.get("source_dir", root))))
    _, compiled = _normalize_compile_db(scope.case_root, mapping)
    if place.split("/")[0] == "..":
        return BuildText(None, unread={prefix + name: NO_PLACE for name in compiled})

    def placed(name: str) -> str:
        return prefix + posixpath.normpath(posixpath.join(place, name.removeprefix(BUILD)))

    kept = {str(row["scratch_path"]): row for row in mapping.get("build_files", ())}
    texts = {name: scope.case_root / name for name in kept if is_text(scope.case_root / name)}
    own = {str(row["target_path"]): str(row["sha256"]) for row in mapping["files"]}
    unread = {placed(name): REPLACED for name in texts if own.get(placed(name), kept[name]["sha256"]) != kept[name]["sha256"]}
    headers_only: dict[str, str] = {}
    sources = []
    found = _commands_of(scope, compiled)
    for name in sorted(set(compiled)):
        if name not in texts:
            unread[placed(name)] = NO_TEXT
        elif name not in found:
            unread[placed(name)] = NO_COMMAND
        elif all(map(makes_header, found[name])) and not COMMENTS.sub("", texts[name].read_text("utf-8", "replace")).strip():
            headers_only[placed(name)] = ONLY_A_HEADER
        else:
            sources.append({"target_path": placed(name), "sha256": kept[name]["sha256"],
                            "scratch_path": "source/" + placed(name).removeprefix(prefix)})
    commands = ()
    if sources:
        rows, _ = _normalize_compile_db(scope.case_root, {**mapping, "files": [*mapping["files"], *sources]})
        paths = {row["target_path"] for row in sources}
        commands = tuple(row for row in rows if row["target_path"] in paths)
        unread.update(dict.fromkeys(paths - {row["target_path"] for row in commands}, NO_COMMAND))
    return BuildText(place, {placed(name): path for name, path in texts.items() if placed(name) not in own},
                     commands, unread, headers_only)
