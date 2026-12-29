"""Which lines of a function the preprocessor left out of a reviewed build, from a compiler front end's own records.

The producer (``docs/architecture/macro-facts.md``) writes one record per file and build with the line ranges that this
build did not compile. Only a positive record counts: a file without one, one with another text, or one whose ranges are
unknown says nothing, and a header is always unknown because every file that includes it can decide otherwise.
"""
from __future__ import annotations

from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any

from . import c_subjects, side_context
from .recorded_expansions import read_records

SCHEMA, KIND = "appsec-review/compiled-branches/1", "left_out_lines"
ACCEPTED_REASONS = frozenset({"included_source_not_reviewed"})  # as for a macro use: the record holds without them

side_context.register(KIND, (
    " A `left_out_lines` entry lists lines of the asked function that the preprocessor left out of a build, by its "
    "recorded result for the condition on line `directive`: there they are no part of the program. This holds only for "
    "the `builds` named; it says nothing about the other builds or the other lines. Judge what is compiled, and do not "
    "take a line that is left out as what makes a control hold or fail in that build."))

Ranges = tuple[tuple[int, int, int], ...]


class Branches:
    """The left-out ranges by path and build, with the hash of the text they are for."""

    def __init__(self, files: Mapping[str, Mapping[str, tuple[str, Ranges | None]]]) -> None:
        self._files = files

    def of(self, record: Mapping[str, Any], reviewed: Iterable[str], *, unrecorded: int = 0
           ) -> tuple[dict[str, Any] | None, dict[str, int]]:
        """The entry for the lines of the asked function that some build leaves out, and the condition per build if
        every build leaves out the whole function.

        ``reviewed`` are all reviewed builds, also those that did not read the file: one without a record for it proves
        nothing. ``unrecorded`` is the number of reviewed builds without compiler records.
        """
        subject, locator = record.get("source_subject") or {}, record["reference"]["locator"]
        if subject.get("language") != c_subjects.LANGUAGE or subject.get("kind") != "function":
            return None, {}
        first, last = locator["lines"]
        builds = self._files.get(locator["path"], {})
        shown: dict[tuple[int, int, int], list[str]] = {}
        whole: dict[str, int] = {}
        for label, (sha256, ranges) in sorted(builds.items()):
            for start, end, directive in ranges or () if sha256 == locator.get("file_sha256") else ():
                if start <= first and last <= end:
                    whole[label] = directive
                if start <= last and first <= end:
                    shown.setdefault((max(start, first), min(end, last), directive), []).append(label)
        everywhere = (bool(whole) and not unrecorded and whole.keys() == {*reviewed, *builds}
                      and subject.get("complete") is True and not record.get("truncated"))
        entry = {"kind": KIND, "name": subject.get("name"), "path": locator["path"], "lines": [first, last],
                 "not_compiled": [{"builds": labels, "lines": [start, end], "directive": directive}
                                  for (start, end, directive), labels in sorted(shown.items())]}
        return entry if shown else None, whole if everywhere else {}


def load(root: Path, name: str, sha256: str) -> Branches | None:
    """The records of the named file, or ``None`` if its hash is not ``sha256``."""
    files: dict[str, dict[str, tuple[str, Ranges | None]]] = {}

    def add(value: Mapping[str, Any]) -> None:
        if value["schema"] != SCHEMA:
            raise ValueError("schema")
        path, build, digest = value["path"], value["build"], value["source_sha256"]
        # Null if the build's database does not have the file.
        compared = value["source_matches"] is None or type(value["source_matches"]) is bool
        if not isinstance(path, str) or not isinstance(build, str) or not compared:
            raise TypeError("place")
        if build in files.setdefault(path, {}):
            raise ValueError("the same file twice")
        files[path][build] = digest, _ranges(value)

    return Branches(files) if read_records("compiled_branches", root, name, sha256, add) else None


def _ranges(value: Mapping[str, Any]) -> Ranges | None:
    """The ranges a build left out, ``None`` if that is not known for the reviewed text."""
    left_out, reasons = value["not_compiled"], value.get("reasons") or []
    if not isinstance(reasons, list):
        raise TypeError("reasons")
    if left_out is None:
        return None
    found = tuple((item["first"], item["last"], item["directive"]) for item in left_out)
    if any(type(number) is not int for item in found for number in item) or any(
            not 0 < first <= last for first, last, _ in found):
        raise ValueError("not_compiled")
    known = value["source_matches"] and isinstance(value["compiled"], int) and value["compiled"] > 0
    return found if known and ACCEPTED_REASONS.issuperset(reasons) else None
