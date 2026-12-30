"""Read what the recorded C and C++ builds compiled: their accepted file lists and their compiler records."""
from __future__ import annotations

from collections.abc import Mapping, Sequence
import json
from pathlib import Path, PurePosixPath
from typing import Any
import zipfile
import zlib

from appsec_review.graph.catalog import LANGUAGE_ALIASES
from appsec_review.jobs.artifacts import CODEQL_DATABASE, CODEQL_PLAN_AND_SUMMARY
from appsec_review.jobs.job_code_graph_index.build_membership import build_memberships, uncompiled_files
from appsec_review.jobs.job_owasp_control_assessment.recorded_builds import NotRecorded, command_macros, recorded_build
from appsec_review.owasp_workbench.build_files import BuildFiles
from appsec_review.owasp_workbench.preprocessor import Build, SwitchedOff
from appsec_review.reachability.outside import SourceArchive
from appsec_review.reachability.published import cpp_databases
from appsec_review.runtime.artifacts import resolve_artifact_inputs, sanitize_instance_slug


def accepted_build_files(job: Any) -> tuple[BuildFiles, list[str]]:
    """The build file lists and the reasons why some are missing.

    An unusable list makes its files ``unknown``; it never fails the job and never makes a file ``not_compiled``.
    Code is left out of the assessment only where every build that could contain it also has usable compiler
    records. Otherwise the lists only order and label evidence.
    """
    try:
        documents = _plan_and_summary(job)
        if not documents["plan.json"]:
            return BuildFiles(), []
        if any(len(found) != 1 or not isinstance(found[0], Mapping) for found in documents.values()):
            return BuildFiles(), [_unavailable("the accepted CodeQL plan and summary are not one readable pair")]
        [plan], [summary] = documents["plan.json"], documents["summary.json"]
        scopes = [scope for scope in plan.get("scopes") or ()
                  if LANGUAGE_ALIASES.get(str(scope.get("language") or "").strip().lower()) == "cpp"]
        memberships = build_memberships(job.run_root, scopes, summary)
        scopes = [{**scope, "build_membership": memberships[str(scope["scope_id"])]} for scope in scopes]
        reasons = [_unavailable(f"{scope_id}: {item['reason']}") for scope_id, item in sorted(memberships.items())
                   if item["compiled"] is None]
        read = {scope_id: frozenset(item["compiled"]) for scope_id, item in sorted(memberships.items())
                if item["compiled"] is not None}
        uncompiled = uncompiled_files(scopes)
        builds, unreadable = _recorded(job.run_root, [scope for scope in scopes if str(scope["scope_id"]) in read],
                                       summary)
        reasons += [f"compiler records of a build are unavailable ({scope_id}: {reason}); code its preprocessor "
                    "switched off is still assessed" for scope_id, reason in unreadable.items()]
        if not builds:
            return BuildFiles(read, uncompiled), reasons
        planned = {str(scope["scope_id"]): {str(item["path"]) for item in scope.get("files", ())} for scope in scopes}
        everywhere = len(builds) == len(scopes)
        undecided = set().union(*(files for scope_id, files in planned.items() if scope_id not in builds))
        decided = frozenset(set().union(*planned.values()) - undecided)
        return BuildFiles(
            read, uncompiled, left_out=uncompiled & decided,
            planned_folders=frozenset(PurePosixPath(path).parent.as_posix() for path in decided)
            if everywhere else frozenset(),
            switched_off=SwitchedOff(list(builds.values()), None if everywhere else decided),
            recorded=_named_builds(builds, scopes), unrecorded=len(scopes) - len(builds)), reasons
    except (AttributeError, KeyError, OSError, TypeError, ValueError) as exc:
        return BuildFiles(), [_unavailable(f"the accepted CodeQL plan or summary could not be read "
                                           f"({type(exc).__name__})")]


class BuildTexts:
    """The text of files of the recorded builds, as their CodeQL databases keep it, and the macros of their command lines.

    Nothing is opened before it is asked for. A text that can't be had is an empty answer, never an error.
    """

    def __init__(self, job: Any) -> None:
        self._job = job
        self._scopes: dict[str, str] | None = None
        self._archives: dict[str, SourceArchive] = {}

    def __call__(self, database: str, path: str) -> Sequence[bytes]:
        try:
            if self._scopes is None:
                self._scopes = cpp_databases(self._job.run_root)[0]
            scope = self._scopes[database]
            folder = next(item.path for item in resolve_artifact_inputs(self._job.run_root, CODEQL_DATABASE)
                          if item.instance == sanitize_instance_slug(scope)) / "database"
            if not path:
                return [self._command_macros(scope, folder)]
            if database not in self._archives:
                self._archives[database] = SourceArchive(folder / "src.zip")
            return self._archives[database].texts(path)
        except (AttributeError, KeyError, OSError, RuntimeError, StopIteration, TypeError, ValueError, zipfile.BadZipFile,
                zlib.error):
            return []

    def _command_macros(self, scope: str, folder: Path) -> bytes:
        documents = _plan_and_summary(self._job)
        [plan], [summary] = documents["plan.json"], documents["summary.json"]
        [planned] = [row for row in plan["scopes"] if str(row["scope_id"]) == scope]
        return command_macros(folder, source_prefix=planned.get("external_source_prefix"), extraction=_checks(summary).get(scope))


def _plan_and_summary(job: Any) -> dict[str, list[Any]]:
    documents: dict[str, list[Any]] = {"plan.json": [], "summary.json": []}
    for item in job.inputs(CODEQL_PLAN_AND_SUMMARY):
        for name, found in documents.items():
            path = item.path if item.path.name == name else item.path / name
            if path.is_file():
                found.append(json.loads(path.read_text(encoding="utf-8")))
    return documents


def _checks(summary: Mapping[str, Any]) -> dict[str, Any]:
    """The accepted check of the extractor logs of each build."""
    return {str(row.get("scope_id")): (row.get("source_coverage") or {}).get("extraction")
            for row in summary.get("scopes") or () if isinstance(row, Mapping)}


def _named_builds(builds: Mapping[str, Build], scopes: Sequence[Mapping[str, Any]]) -> dict[str, Build]:
    """The builds by the name of the database they came from, or by scope where that name is missing or shared."""
    names = {str(scope["scope_id"]): str(scope.get("external_database_id") or "").strip() for scope in scopes}
    given = list(names.values())
    return {names[scope_id] if names[scope_id] and given.count(names[scope_id]) == 1 else scope_id: build
            for scope_id, build in builds.items()}


def _recorded(run_root: Path, scopes: Sequence[Mapping[str, Any]], summary: Mapping[str, Any]
              ) -> tuple[dict[str, Build], dict[str, str]]:
    """Per build what its compiler records say, or why they cannot be used."""
    checks = _checks(summary)
    folders = {item.instance: item.path for item in resolve_artifact_inputs(run_root, CODEQL_DATABASE)}
    builds: dict[str, Build] = {}
    reasons: dict[str, str] = {}
    for scope_id, scope in sorted((str(scope["scope_id"]), scope) for scope in scopes):
        try:
            builds[scope_id] = recorded_build(folders[sanitize_instance_slug(scope_id)] / "database",
                                              source_prefix=scope.get("external_source_prefix"),
                                              extraction=checks.get(scope_id))
        except NotRecorded as exc:
            reasons[scope_id] = str(exc)
        except (KeyError, OSError, TypeError, ValueError) as exc:
            reasons[scope_id] = f"they could not be read ({type(exc).__name__})"
    return builds, reasons


def _unavailable(reason: str) -> str:
    return f"list of files compiled by a build is unavailable ({reason}); the build membership of its files is unknown"
