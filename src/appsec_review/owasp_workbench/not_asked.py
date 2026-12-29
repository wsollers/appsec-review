"""Name the questions that reading more source cannot answer, instead of paying a model to say so.

Two facts decide, and both are about the code of the question, never about its control:

* the function does nothing: its whole body is empty or only returns a constant;
* the file is a bundled copy of a known release of an open-source library, whose known vulnerabilities
  ``job_dependency_intelligence`` looks up by version.

A question that is set aside stays unresolved with its reason. It is never satisfied.
"""
from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from pathlib import PurePosixPath
import re
from typing import Any

STUB = "does_nothing"
LIBRARY = "bundled_library"
_STUB_REASON = ("not assessed: the function does nothing in the reviewed source (its body is empty or only returns a "
                "constant), so it shows neither that the control holds nor that it fails; what that means is decided "
                "where it is called")
_LIBRARY_REASON = ("not assessed: the file is a bundled copy of {name} {version}; its known vulnerabilities are looked "
                   "up by version in the dependency analysis, and local changes to the copy are not reviewed here")

_COMMENT = re.compile(r"//[^\n]*|/\*.*?\*/", re.DOTALL)
# ``(void)x;`` and macros such as ``UNREFERENCED_PARAMETER(x);`` only silence a compiler warning.
_UNUSED = r"(?:\(\s*void\s*\)\s*\w+\s*;|(?i:\w*(?:unreferenced|unused)\w*)\s*\(\s*\w+(?:\s*,\s*\w+)*\s*\)\s*;)"
_NUMBER = r"[-+]?(?:0[xX][0-9a-fA-F]+|\d+(?:\.\d*)?|\.\d+)[uUlLfF]*"
# A text with content may be a built-in secret and a name may hide a setting, so neither counts as a constant.
_CONSTANT = rf"(?:true|false|TRUE|FALSE|nullptr|NULL|{_NUMBER}|'(?:\\?.)'|\"\"|\{{\s*\}})"
_NOTHING = re.compile(rf"\s*(?:{_UNUSED}\s*)*(?:return(?:\s+{_CONSTANT}|\s*\{{\s*\}})?\s*;\s*)?")


def does_nothing(record: Mapping[str, Any]) -> bool:
    """Whether this evidence is a whole C or C++ function that has no effect and returns nothing it worked out."""
    subject = record.get("source_subject") or {}
    text = record.get("excerpt")
    if (subject.get("language") != "c-cpp" or subject.get("kind") != "function" or subject.get("complete") is not True
            or not isinstance(text, str) or record.get("truncated")
            or (record.get("redaction") or {}).get("applied")):
        return False
    text = _COMMENT.sub(" ", text)
    head, opened, rest = text.partition("{")
    body, closed, tail = rest.rpartition("}")
    # A single colon starts the initialisers of a constructor, which do work outside the body.
    if not opened or not closed or tail.strip(" \t\r\n;") or "#" in text or ":" in head.replace("::", ""):
        return False
    return _NOTHING.fullmatch(body) is not None


def _plain(text: Any) -> str:
    return re.sub(r"[^a-z0-9]", "", str(text or "").lower())


def _release(payload: Mapping[str, Any]) -> tuple[str, str, str, frozenset[str]] | None:
    """Name, version, folder and files of a bundled library whose release and license the source itself states."""
    candidate = payload.get("native_candidate")
    if not isinstance(candidate, Mapping):
        return None
    metadata = candidate.get("metadata") or {}
    claims = metadata.get("sbom_claims") or {}
    identity, version = candidate.get("identity") or {}, claims.get("version") or {}
    root = str(candidate.get("package_root") or "").strip("/")
    unresolved = any((gap.get("kind") if isinstance(gap, Mapping) else gap) == "advisory_version_unresolved"
                     for gap in payload.get("gaps") or ())
    if (candidate.get("root_id") != "target" or root in {"", "."} or unresolved
            or any(claim.get("status") != "corroborated" or not claim.get("value") for claim in (identity, version))
            or not (claims.get("license_declared") or {}).get("value")):
        return None
    listed = (metadata.get("curation") or {}).get("supporting_paths") or ()
    files = frozenset(path for path in listed if isinstance(path, str) and path.startswith(root + "/"))
    return (str(identity["value"]), str(version["value"]), root, files) if files else None


def library_files(packages: Iterable[Mapping[str, Any]], owners: Mapping[str, Sequence[str]],
                  components: Mapping[str, Mapping[str, Any]]) -> dict[str, dict[str, str]]:
    """The source files that belong to a bundled library, each with the library's name and version.

    ``owners`` names the components of each accepted source file, ``components`` gives each its ``root``,
    ``name`` and ``paths``. A target may itself be such a library. So a file only counts when every component
    that owns it also has source outside the library's folder and is not named after the library.
    """
    found: dict[str, dict[str, str]] = {}
    for payload in packages:
        release = _release(payload)
        if release is None:
            continue
        name, version, root, files = release

        def bundled_in(component: str) -> bool:
            facts = components.get(component) or {}
            names = (facts.get("name"), PurePosixPath(str(facts.get("root") or "")).name)
            return (bool(_plain(name)) and not any(_plain(name) in _plain(item) for item in names)
                    and any(not path.startswith(root + "/") for path in facts.get("paths") or ()))

        for path in sorted(files & owners.keys()):
            if owners[path] and all(bundled_in(component) for component in owners[path]):
                found.setdefault(path, {"name": name, "version": version})
    return found


def _set_aside(item: Mapping[str, Any], records: Mapping[str, Mapping[str, Any]],
               libraries: Mapping[str, Mapping[str, str]]) -> dict[str, Any] | None:
    subject = item.get("subject") or {}
    library = libraries.get((subject.get("locator") or {}).get("path"))
    if library is not None:
        return {**item, "supported": False, "reason": _LIBRARY_REASON.format(**library),
                "not_asked": {"why": LIBRARY, **library}}
    cited = [records.get(evidence_id) for evidence_id in item.get("evidence_ids") or ()]
    if cited and all(record is not None and does_nothing(record) for record in cited):
        return {**item, "supported": False, "reason": _STUB_REASON, "not_asked": {"why": STUB}}
    return None


def set_aside(packages: Sequence[dict[str, Any]], libraries: Mapping[str, Mapping[str, str]]
              ) -> dict[str, dict[str, int]]:
    """Mark the questions that no model is asked; return how many per reason and control."""
    counts: dict[str, dict[str, int]] = {}
    for package in packages:
        records = {record["evidence_id"]: record for record in package.get("evidence_references", ())}
        control = str(package["control"]["id"])
        items = []
        for item in package["proof_obligations"]:
            marked = _set_aside(item, records, libraries) if item.get("supported") else None
            if marked is not None:
                of_reason = counts.setdefault(marked["not_asked"]["why"], {})
                of_reason[control] = of_reason.get(control, 0) + 1
            items.append(marked or item)
        package["proof_obligations"] = items
    return {why: dict(sorted(of_reason.items())) for why, of_reason in sorted(counts.items())}
