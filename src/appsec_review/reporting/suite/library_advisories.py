"""Whether the run found known vulnerabilities for a library that a Lean decision relies on.

This is context for a reader. The decisions are made and saved before anything here is read, so it can
change none of them. A library is found only by its folder in the target or by its exact package URL. A
matching name alone is never enough, and then the answer is that nothing is known.
"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
from typing import Any

from .lean_determination import LibraryCopy

_ALTERNATE_VENDOR = "alternate_vendor"


class LookupState(StrEnum):
    KNOWN = "known"
    NONE_FOUND = "none_found"
    UNKNOWN = "unknown"


@dataclass(frozen=True, slots=True)
class LookupAnswer:
    """``short`` fits into a list, and ``detail`` says it in full sentences."""

    state: LookupState
    short: str
    detail: str

    @classmethod
    def not_looked_up(cls, why: str) -> LookupAnswer:
        return cls(LookupState.UNKNOWN, "not looked up", f"Not looked up: {why}.")

    @classmethod
    def unclear(cls, why: str) -> LookupAnswer:
        return cls(LookupState.UNKNOWN, "looked up without a clear answer", f"Looked up without a clear answer: {why}.")


class LibraryAdvisories:
    """The run's list of dependencies with what its advisory lookup found for them."""

    def __init__(self, dependencies: Mapping[str, Any] | None, lookup: Mapping[str, Any] | None) -> None:
        self._dependencies = [row for row in _rows(dependencies, "dependencies") if row.get("domain") == "target"]
        self._components, self._matches = _rows(lookup, "components"), _rows(lookup, "matches")
        self._cut_off = any("beyond match_limit" in str(gap) for gap in (lookup or {}).get("gaps") or ())
        self._missing: str | None = None
        if dependencies is None and lookup is None:
            self._missing = "the report does not read the advisory lookup of the run"
        elif dependencies is None or lookup is None:
            self._missing = "this run published no " + ("list of dependencies" if lookup else "advisory lookup")
        elif lookup.get("coverage_disposition") == "CONFIGURED_DISABLED":
            self._missing = "the advisory lookup was switched off in this run"

    def about(self, copy: LibraryCopy) -> LookupAnswer:
        if copy.bundled:
            return self._in_folder(copy.bundled.path, copy.bundled.version)
        if copy.package:
            found = [row for row in self._components if row.get("purl") == copy.package.purl]
            return self._answer(found[0]) if len(found) == 1 else LookupAnswer.not_looked_up(
                "the analysed build links the system's copy")
        if copy.file:
            return LookupAnswer.not_looked_up("no package of the build image owns this file")
        if copy.headers:
            return LookupAnswer.not_looked_up(
                "it was compiled from headers of the build image, and the records do not name their package")
        return LookupAnswer.not_looked_up("the records do not name the library and its version")

    def _in_folder(self, folder: str, version: str) -> LookupAnswer:
        if self._missing:
            return LookupAnswer.not_looked_up(self._missing)
        rows = [row for row in self._dependencies if row.get("package_root") == folder]
        names = sorted({str(row.get("name")) for row in rows})
        if not rows:
            return LookupAnswer.not_looked_up("the run's list of dependencies has no library in this folder")
        if len(names) > 1:
            return LookupAnswer.not_looked_up(
                f"the run's list of dependencies has several libraries in this folder, {', '.join(names)}")
        versions = sorted({str(row["version"]) for row in rows if row.get("version")})
        if not versions:
            return LookupAnswer.not_looked_up("the run's list of dependencies has no version for this folder")
        if any(_plain(row) != _plain(version) for row in versions):
            return LookupAnswer.not_looked_up(
                f"the run's list of dependencies has version {', '.join(versions)} in this folder")
        ids = {row.get("dependency_id") for row in rows}
        found = [row for row in self._components if ids.intersection(row.get("dependency_ids") or ())]
        if len(found) != 1:
            return LookupAnswer.not_looked_up("the advisory lookup of this run did not cover this library")
        return self._answer(found[0])

    def _answer(self, component: Mapping[str, Any]) -> LookupAnswer:
        status, open_ids = component.get("status"), sorted(map(str, component.get("unknown_advisories") or ()))
        if status is None:
            return LookupAnswer.not_looked_up("the advisory data could not be used in this run")
        undecided = (f"{len(open_ids)} could not be compared with this version, {', '.join(open_ids)}" if open_ids else "")
        incomplete = bool(component.get("rows_truncated"))
        if status == "matched":
            return self._known(component, undecided, incomplete or self._cut_off)
        rows, rejected = component.get("row_count"), component.get("rows_rejected")
        if status == "no_match" and not open_ids and not incomplete and isinstance(rows, int) and rows == rejected:
            return LookupAnswer(LookupState.NONE_FOUND, "none found", "Looked up, none found." + (
                "" if rows else f" The advisory data has no product named {component.get('name')}."))
        return LookupAnswer.unclear(undecided or "the lookup reached its limit before it had read every record")

    def _known(self, component: Mapping[str, Any], undecided: str, incomplete: bool) -> LookupAnswer:
        ids = set(component.get("dependency_ids") or ())
        rows = [row for row in self._matches if row.get("purl") == component.get("purl")
                and ids.intersection(row.get("dependency_ids") or ())]
        sure = sorted({str(row.get("cve_id")) for row in rows if row.get("confidence") != _ALTERNATE_VENDOR})
        other = sorted({str(row.get("cve_id")) for row in rows} - set(sure))
        detail = [f"{len(sure)} known: {', '.join(sure)}."] if sure else []
        if other:
            detail.append(f"{len(other)} known for a product of the same name from another vendor, so less certain: "
                          f"{', '.join(other)}.")
        if undecided:
            detail.append(f"{undecided}.")
        if incomplete:
            detail.append("There may be more, because the lookup reached its limit.")
        return LookupAnswer(LookupState.KNOWN, f"{'at least ' * incomplete}{len(sure) + len(other)}", " ".join(detail))


def _rows(document: Mapping[str, Any] | None, name: str) -> list[Mapping[str, Any]]:
    found = (document or {}).get(name)
    return [row for row in found if isinstance(row, Mapping)] if isinstance(found, list) else []


def _plain(version: str) -> str:
    return version.strip().casefold().removeprefix("v")
