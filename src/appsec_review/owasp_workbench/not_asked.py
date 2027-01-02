"""Name the questions that reading more source cannot answer, instead of paying a model to say so.

Three facts decide, and all are about the code of the question, never about its control:

* the function does nothing: its whole body is empty, and nothing selects it as code that protects something.
  A constant answer (``return true;``) is an answer, and an empty check, login or end of a session protects
  nothing: all are asked about;
* the file is a bundled copy of a known release of an open-source library, whose known vulnerabilities
  ``job_dependency_intelligence`` did look up by version;
* the preprocessor left the whole function out of every reviewed build, by the compiler's own record.

A question that is set aside stays unresolved with its reason. It is never satisfied.
"""
from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from pathlib import PurePosixPath
import re
from typing import Any

from .c_subjects import CRYPTOGRAPHY, LOGIN_CHECK, REMOTE_REQUEST, SESSION_STATE, SIGN_IN, scan_excerpt
from .session_code import words

STUB = "does_nothing"
LIBRARY = "bundled_library"
NOT_COMPILED = "not_compiled"
_STUB_REASON = ("not assessed: the function does nothing in the reviewed source (its body is empty) and its name "
                "names no protection, so it shows neither that the control holds nor that it fails; what that means is decided "
                "where it is called")
_LIBRARY_REASON = ("not assessed: the file is a bundled copy of {name} {version}; its known vulnerabilities are looked "
                   "up by version in the dependency analysis, and local changes to the copy are not reviewed here")
_NOT_COMPILED_REASON = ("not assessed: a preprocessor condition leaves the whole function out of every reviewed build "
                        "({builds}), so it is in no reviewed program; that shows neither that the control holds nor "
                        "that it fails, and another build can contain it")

_COMMENT = re.compile(r"//[^\n]*|/\*.*?\*/", re.DOTALL)
# ``(void)x;`` and macros such as ``UNREFERENCED_PARAMETER(x);`` only silence a compiler warning. A function
# such as ``RevokeUnusedTokens(x);`` does something, so only all-capital names are taken for these macros.
_UNUSED = (r"(?:\(\s*void\s*\)\s*\w+\s*;"
           r"|[A-Z0-9_]*(?:UNREFERENCED|UNUSED)[A-Z0-9_]*\s*\(\s*\w+(?:\s*,\s*\w+)*\s*\)\s*;)")
_NOTHING = re.compile(rf"\s*(?:{_UNUSED}\s*)*(?:return\s*;\s*)?")
# Words of a function's name that promise a protection: when such a function does nothing, that is the finding.
_PROTECTS = re.compile(
    r"check|valid|verif|auth|permi[ts]|allow|deny|denied|reject|requir|enforc|ensur|assert|guard|protect|secur"
    r"|saniti|escap|filter|limit|clear|wip(?:e|ing)|eras|scrub|cleans|purg|revok|expir|crypt|cipher|hash|audit"
    r"|^zero|zero$|^(?:un)?lock|^logs?$|^logg|^log(?:in|on|out|off)$|^sign(?:s|ed|ature|atures)?$")

# The rules that select a function because it handles a login, a session, a key or a request from outside. An
# empty body is the finding there. Logging is not among them: its rule also selects constructors by their class.
_PROTECTION_RULES = frozenset({SESSION_STATE, SIGN_IN, LOGIN_CHECK, CRYPTOGRAPHY, REMOTE_REQUEST})


def does_nothing(record: Mapping[str, Any]) -> bool:
    """Whether this evidence is a whole C or C++ function that is empty and is not there to protect something."""
    subject = record.get("source_subject") or {}
    text, name = record.get("excerpt"), subject.get("name")
    if (subject.get("language") != "c-cpp" or subject.get("kind") != "function" or subject.get("complete") is not True
            or not isinstance(text, str) or not isinstance(name, str) or not name or record.get("truncated")
            or (record.get("redaction") or {}).get("applied")):
        return False
    excerpt, text = text, _COMMENT.sub(" ", text)
    head, opened, rest = text.partition("{")
    body, closed, tail = rest.rpartition("}")
    # A single colon starts the initialisers of a constructor, which do work outside the body.
    if not opened or not closed or tail.strip(" \t\r\n;") or "#" in text or ":" in head.replace("::", ""):
        return False
    return (_NOTHING.fullmatch(body) is not None
            and not any(_PROTECTS.search(word) for word in words(name.rpartition("::")[2]))
            and not any(_PROTECTION_RULES & set(function.families) for function in scan_excerpt(excerpt).functions))


def _plain(text: Any) -> str:
    return re.sub(r"[^a-z0-9]", "", str(text or "").lower())


def _posix(path: Any) -> str:
    return str(path or "").replace("\\", "/")


def _looked_up(lookups: Iterable[Mapping[str, Any]]) -> frozenset[tuple[str, str]]:
    """The dependencies, each with its version, that were compared with every known vulnerability of the product.

    A product without a single database row was compared with nothing, so its result proves nothing.
    """
    # Imported here because jobs that this job's own inputs depend on import this package.
    from ..jobs.job_dependency_intelligence.native_advisories import RECORD_KIND_SUMMARY, TOOL_ID

    return frozenset(
        (str(dependency), str(row.get("package_version")))
        for row in lookups
        if row.get("record_kind") == RECORD_KIND_SUMMARY and row.get("tool_id") == TOOL_ID
        and row.get("scan_outcome") in {"matched", "no_match"} and row.get("rows_truncated") is False
        and isinstance(row.get("row_count"), int) and row["row_count"] > 0
        for dependency in row.get("dependency_ids") or ())


def _own_files(name: str, root: str, listed: Iterable[Any]) -> frozenset[str]:
    """The listed files that carry the library's own name.

    The dependency analysis lists every source file of the folder, also one that a team added to it. The name
    decides, and when two implementation files share it, nothing tells which one belongs to the library.
    """
    files = {path for path in map(_posix, listed)
             if path.startswith(root + "/") and _plain(PurePosixPath(path).stem) == _plain(name)}
    implementations = [path for path in files if not PurePosixPath(path).suffix.lower().startswith(".h")]
    return frozenset(files) if len(implementations) < 2 else frozenset()


def _release(payload: Mapping[str, Any], looked_up: frozenset[tuple[str, str]]) -> tuple[str, str, str, frozenset[str]] | None:
    """Name, version, folder and files of a bundled library that states its release and license and was looked up."""
    candidate = payload.get("native_candidate")
    if not isinstance(candidate, Mapping):
        return None
    metadata = candidate.get("metadata") or {}
    claims = metadata.get("sbom_claims") or {}
    identity, version = candidate.get("identity") or {}, claims.get("version") or {}
    root = _posix(candidate.get("package_root")).strip("/")
    unresolved = any((gap.get("kind") if isinstance(gap, Mapping) else gap) == "advisory_version_unresolved"
                     for gap in payload.get("gaps") or ())
    if (candidate.get("root_id") != "target" or root in {"", "."} or unresolved
            or any(claim.get("status") != "corroborated" or not claim.get("value") for claim in (identity, version))
            or not (claims.get("license_declared") or {}).get("value")
            or (str(payload.get("dependency_id")), str(version["value"])) not in looked_up):
        return None
    files = _own_files(str(identity["value"]), root, (metadata.get("curation") or {}).get("supporting_paths") or ())
    return (str(identity["value"]), str(version["value"]), root, files) if files else None


def library_files(packages: Iterable[Mapping[str, Any]], lookups: Iterable[Mapping[str, Any]],
                  owners: Mapping[str, Sequence[str]], components: Mapping[str, Mapping[str, Any]]
                  ) -> dict[str, dict[str, str]]:
    """The source files that belong to a bundled library, each with the library's name and version.

    ``lookups`` are the results of the vulnerability lookup: a library without one is not set aside.
    ``owners`` names the components of each accepted source file, ``components`` gives each its ``root``,
    ``name`` and ``paths``. A target may itself be such a library. So a file only counts when every component
    that owns it also has source outside the library's folder and is not named after the library.
    """
    looked_up = _looked_up(lookups)
    owners = {_posix(path): items for path, items in owners.items()}
    found: dict[str, dict[str, str]] = {}
    for payload in packages:
        release = _release(payload, looked_up)
        if release is None:
            continue
        name, version, root, files = release

        def bundled_in(component: str) -> bool:
            facts = components.get(component) or {}
            names = (facts.get("name"), PurePosixPath(_posix(facts.get("root"))).name)
            return (bool(_plain(name)) and not any(_plain(name) in _plain(item) for item in names)
                    and any(not _posix(path).startswith(root + "/") for path in facts.get("paths") or ()))

        for path in sorted(files & owners.keys()):
            if owners[path] and all(bundled_in(component) for component in owners[path]):
                found.setdefault(path, {"name": name, "version": version})
    return found


def _set_aside(item: Mapping[str, Any], records: Mapping[str, Mapping[str, Any]],
               libraries: Mapping[str, Mapping[str, str]], not_compiled: Mapping[str, Mapping[str, int]]
               ) -> dict[str, Any] | None:
    subject = item.get("subject") or {}
    library = libraries.get(_posix((subject.get("locator") or {}).get("path")))
    if library is not None:
        return {**item, "supported": False, "reason": _LIBRARY_REASON.format(**library),
                "not_asked": {"why": LIBRARY, **library}}
    identities = item.get("evidence_ids") or ()
    if identities and all(not_compiled.get(identity) for identity in identities):
        conditions = sorted({f"{build}: line {line}" for identity in identities
                             for build, line in not_compiled[identity].items()})
        return {**item, "supported": False, "reason": _NOT_COMPILED_REASON.format(builds="; ".join(conditions)),
                "not_asked": {"why": NOT_COMPILED, "conditions": conditions}}
    cited = [records.get(evidence_id) for evidence_id in identities]
    if cited and all(record is not None and does_nothing(record) for record in cited):
        return {**item, "supported": False, "reason": _STUB_REASON, "not_asked": {"why": STUB}}
    return None


def set_aside(packages: Sequence[dict[str, Any]], libraries: Mapping[str, Mapping[str, str]],
              not_compiled: Mapping[str, Mapping[str, int]] | None = None) -> dict[str, dict[str, int]]:
    """Mark the questions that no model is asked; return how many per reason and control.

    ``not_compiled`` names the evidence of functions in no reviewed build, with the line of the condition per build.
    """
    counts: dict[str, dict[str, int]] = {}
    for package in packages:
        records = {record["evidence_id"]: record for record in package.get("evidence_references", ())}
        control = str(package["control"]["id"])
        items = []
        for item in package["proof_obligations"]:
            marked = _set_aside(item, records, libraries, not_compiled or {}) if item.get("supported") else None
            if marked is not None:
                of_reason = counts.setdefault(marked["not_asked"]["why"], {})
                of_reason[control] = of_reason.get(control, 0) + 1
            items.append(marked or item)
        package["proof_obligations"] = items
    return {why: dict(sorted(of_reason.items())) for why, of_reason in sorted(counts.items())}
