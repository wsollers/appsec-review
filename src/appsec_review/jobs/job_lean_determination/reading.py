"""Reads what earlier jobs published. A record that can't be used is noted and doesn't end the job."""
from __future__ import annotations

from collections import defaultdict
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import Any

from appsec_review.jobs.artifacts import Artifact
from appsec_review.lean.asking import printable
from appsec_review.runtime import JobContext

#: What reading a published record can raise when it is damaged or was written by another version.
UNREADABLE = (OSError, ValueError, KeyError, TypeError)


@dataclass(frozen=True, slots=True)
class Lost:
    """Input that a job had to do without. ``scope`` is the component, record or kind of record it is about."""

    scope: str
    text: str


def is_placeholder(document: object) -> bool:
    """Whether the runtime wrote this for a job that failed twice."""
    return isinstance(document, Mapping) and document.get("degraded_after_retry_fault") is True


def published_documents(context: JobContext, artifact: Artifact) -> tuple[Any, ...]:
    """What a job published, without such placeholders. Unlike with ``Reader``, damaged JSON is an error."""
    return tuple(row for row in (item.read_json() for item in context.inputs(artifact)) if not is_placeholder(row))


def folder_of(row: Any) -> str:
    """The folder of a published record, which is the name of its component where records are kept by component."""
    return PurePosixPath(row.relative_path).parent.as_posix()


class Reader:
    """Everything that can't be used ends up in ``lost``, with what follows from it."""

    def __init__(self, context: JobContext) -> None:
        self.context, self.lost = context, list[Lost]()

    def records(self, artifact: Artifact, read: Callable[[Any], Any], effect: str) -> tuple[list[tuple[Any, Any]], list[Any]]:
        """The readable records, each with the input it came from, and the inputs that can't be read.

        ``effect`` is a sentence that says what a missing record of this kind means for the claims.
        """
        found, broken = [], defaultdict(list)
        failed = False
        for row in self.context.inputs(artifact):
            try:
                document = row.read_json()
                if is_placeholder(document):
                    failed = True
                else:
                    found.append((row, read(document)))
            except UNREADABLE as error:
                broken[folder_of(row)].append((row, f"{type(error).__name__}: {error}"))
        if failed:
            self.lost.append(Lost(artifact.name, f"{artifact.job} failed and published no {artifact.name}. {effect}"))
        for folder, rows in sorted(broken.items()):
            row, why = rows[0]
            self.lost.append(Lost(folder if folder != "." else artifact.name, (
                f"{len(rows)} record(s) of {artifact.name} can't be read. {effect} "
                f"The first is {row.relative_path}: {printable(why, 200)}")))
        return found, [row for rows in broken.values() for row, _ in rows]
