"""Read the accepted lists of files that the recorded C and C++ builds compiled or included."""
from __future__ import annotations

from collections.abc import Mapping
import json
from typing import Any

from appsec_review.graph.catalog import LANGUAGE_ALIASES
from appsec_review.jobs.artifacts import CODEQL_PLAN_AND_SUMMARY
from appsec_review.jobs.job_code_graph_index.build_membership import build_memberships, uncompiled_files
from appsec_review.owasp_workbench.build_files import BuildFiles


def accepted_build_files(job: Any) -> tuple[BuildFiles, list[str]]:
    """The build file lists and the reasons why some are missing.

    The lists only order and label evidence. An unusable one makes its files ``unknown``; it never fails the
    job and never makes a file ``not_compiled``.
    """
    documents: dict[str, list[Any]] = {"plan.json": [], "summary.json": []}
    try:
        for item in job.inputs(CODEQL_PLAN_AND_SUMMARY):
            for name, found in documents.items():
                path = item.path if item.path.name == name else item.path / name
                if path.is_file():
                    found.append(json.loads(path.read_text(encoding="utf-8")))
        if not documents["plan.json"]:
            return BuildFiles(), []
        if any(len(found) != 1 or not isinstance(found[0], Mapping) for found in documents.values()):
            return BuildFiles(), [_unavailable("the accepted CodeQL plan and summary are not one readable pair")]
        [plan], [summary] = documents["plan.json"], documents["summary.json"]
        scopes = [scope for scope in plan.get("scopes") or ()
                  if LANGUAGE_ALIASES.get(str(scope.get("language") or "").strip().lower()) == "cpp"]
        memberships = build_memberships(job.run_root, scopes, summary)
        scopes = [{**scope, "build_membership": memberships[str(scope["scope_id"])]} for scope in scopes]
        return (BuildFiles({scope_id: frozenset(item["compiled"]) for scope_id, item in sorted(memberships.items())
                            if item["compiled"] is not None}, uncompiled_files(scopes)),
                [_unavailable(f"{scope_id}: {item['reason']}") for scope_id, item in sorted(memberships.items())
                 if item["compiled"] is None])
    except (AttributeError, KeyError, OSError, TypeError, ValueError) as exc:
        return BuildFiles(), [_unavailable(f"the accepted CodeQL plan or summary could not be read "
                                           f"({type(exc).__name__})")]


def _unavailable(reason: str) -> str:
    return f"list of files compiled by a build is unavailable ({reason}); the build membership of its files is unknown"
