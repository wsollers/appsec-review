"""Materialize a Perforce depot path at a pinned submitted changelist without a client workspace.

Only the closed command list of ``source_control.p4_readonly.P4Acquisition`` runs (``info``,
``describe``, ``changes``, ``fstat``, ``print``, and ``trust -i`` into the scratch trust file), so the
acquisition creates no client spec and changes nothing on the server. The ticket is passed to ``p4``
through ``P4PASSWD`` in the child environment only, never on a command line, and target-side
``P4CONFIG``/``P4ENVIRO`` files are ignored. Every printed file is checked against the server's
size and MD5 digest; files whose digest cannot match by construction (keyword expansion, UTF-16 and
unicode translation) are kept and named as gaps.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import os
from pathlib import Path
from typing import Any

from appsec_review.source_control import p4_readonly
from appsec_review.source_control.p4_readonly import P4Acquisition, P4Error, P4Limits, unescape_depot

from .safety import AcquisitionError, base_environment, safe_relative, scrub, tail


SKIPPED_ACTIONS = {"delete", "move/delete"}
UNAVAILABLE_ACTIONS = {"purge", "archive"}
UNVERIFIABLE_BASE_TYPES = {"unicode", "utf16", "utf8"}
MAX_OUTPUT_BYTES = 1024 ** 3
FSTAT_FIELDS = ("depotFile", "headRev", "headType", "headAction", "headChange", "digest", "fileSize")


@dataclass(slots=True)
class PerforceResult:
    server: dict[str, Any]
    changelist: int
    effective_change: int | None
    files: list[dict[str, Any]] = field(default_factory=list)
    gaps: list[dict[str, str]] = field(default_factory=list)
    version: str = ""


def connect(executable: str, *, port: str, user: str, ticket: str, scratch: Path, timeout: int) -> P4Acquisition:
    """An isolated session. Its failures are ``AcquisitionError`` with the ticket removed."""
    environment = base_environment()
    if ticket:
        environment["P4PASSWD"] = ticket
    secrets = tuple(item for item in (ticket,) if item)

    def explain(error: P4Error, server_text: str) -> AcquisitionError:
        query = f"p4 {error.query}"
        if error.reason == p4_readonly.CLIENT_MISSING:
            return AcquisitionError(f"tool is not installed: {executable}", status="REFUSED")
        if error.reason == p4_readonly.CLIENT_UNSUPPORTED and error.detail == "json_output":
            return AcquisitionError(f"{query}: the installed p4 client does not support JSON output (-Mj); "
                                    "install a newer client")
        if error.reason == p4_readonly.CLIENT_UNSUPPORTED and error.detail == "disable_aliases":
            return AcquisitionError("the installed p4 client is older than 2016.1, or did not report its version, "
                                    "so command aliases cannot be disabled")
        if error.reason == p4_readonly.COMMAND_TIMEOUT:
            return AcquisitionError(f"{query} timed out after {timeout}s")
        if error.reason == p4_readonly.OUTPUT_LIMIT:
            return AcquisitionError(f"{query} output exceeded a limit ({error.detail})")
        if error.reason == p4_readonly.PROTOCOL_ERROR:
            return AcquisitionError(f"{query} returned a malformed record")
        if error.exit_code is not None and error.exit_code < 0:
            return AcquisitionError(f"{query} terminated by signal {-error.exit_code}")
        if error.exit_code is not None:
            return AcquisitionError(f"{query} exited {error.exit_code}: {scrub(tail(server_text), secrets)}")
        return AcquisitionError(f"{query} reported: {scrub(server_text.strip(), secrets)[:300]}")

    try:
        return P4Acquisition(executable, environment=environment, scratch=scratch, port=port, user=user,
                             limits=P4Limits(timeout_seconds=timeout, max_output_bytes=MAX_OUTPUT_BYTES,
                                             max_records=10 ** 9), explain=explain)
    except P4Error as error:
        raise AcquisitionError(str(error), status="REFUSED") from None


def materialize(p4: P4Acquisition, *, depot_path: str, changelist: int, trust_fingerprint: str, port: str,
                dest: Path, max_files: int, max_total_bytes: int, max_file_bytes: int,
                max_path_bytes: int) -> PerforceResult:
    try:
        return _materialize(p4, depot_path=depot_path, changelist=changelist, trust_fingerprint=trust_fingerprint,
                            dest=dest, max_files=max_files, max_total_bytes=max_total_bytes,
                            max_file_bytes=max_file_bytes, max_path_bytes=max_path_bytes)
    except P4Error as error:
        raise AcquisitionError(str(error)) from None


def _materialize(p4: P4Acquisition, *, depot_path: str, changelist: int, trust_fingerprint: str, dest: Path,
                 max_files: int, max_total_bytes: int, max_file_bytes: int, max_path_bytes: int) -> PerforceResult:
    version = p4.client_version()
    if trust_fingerprint:
        p4.trust_install(trust_fingerprint)
    info = p4.info().fields
    if info.get("unicode") == "enabled":
        p4.use_utf8()
    server = {key: info[key] for key in ("serverID", "serverVersion", "serverServices", "caseHandling",
                                         "unicode", "serverAddress") if key in info}
    describe = [record.fields for record in p4.describe((changelist,), max_files=1) if record.kind == "stat"]
    if not describe:
        raise AcquisitionError(f"changelist {changelist} was not found", status="REFUSED")
    if describe[0].get("status") != "submitted":
        raise AcquisitionError(f"changelist {changelist} is not submitted", status="REFUSED")
    change = p4.latest_change(depot_path, changelist)
    effective_text = change.fields.get("change", "") if change is not None else ""
    if not effective_text.isdigit():
        raise AcquisitionError(f"no submitted change affects {depot_path} at or before @{changelist}", status="REFUSED")
    effective = int(effective_text)
    records = [record.fields for record in p4.tree_files(depot_path, changelist, FSTAT_FIELDS)
               if record.kind == "stat"]
    result = PerforceResult(server=server, changelist=changelist, effective_change=effective,
                            version=version.text)
    prefix = depot_path[:-3]
    dest.mkdir(parents=True, exist_ok=False)
    total = 0
    seen: set[str] = set()
    for record in sorted(records, key=lambda item: str(item.get("depotFile", ""))):
        depot_file = record.get("depotFile")
        if not isinstance(depot_file, str) or not depot_file.startswith(prefix):
            raise AcquisitionError("p4 fstat returned a file outside the configured depot path")
        relative_text = unescape_depot(depot_file[len(prefix):])
        action = str(record.get("headAction", ""))
        if action in SKIPPED_ACTIONS:
            continue
        relative = safe_relative(relative_text, max_bytes=max_path_bytes)
        folded = relative.as_posix().casefold()
        if folded in seen:
            raise AcquisitionError(f"depot paths collide when case-folded: {relative.as_posix()}")
        seen.add(folded)
        if action in UNAVAILABLE_ACTIONS:
            result.gaps.append({"path": relative.as_posix(), "reason": "perforce_revision_unavailable",
                                "detail": f"head action {action}"})
            continue
        file_type = str(record.get("headType", ""))
        base_type, _, modifiers = file_type.partition("+")
        revision = str(record.get("headRev", ""))
        if not revision.isdigit():
            raise AcquisitionError(f"p4 fstat returned no head revision for {relative.as_posix()}")
        if base_type == "symlink":
            result.gaps.append({"path": relative.as_posix(), "reason": "perforce_symlink_skipped"})
            continue
        size_text = str(record.get("fileSize", ""))
        size = int(size_text) if size_text.isdigit() else None
        if size is not None and size > max_file_bytes:
            raise AcquisitionError(f"file exceeds max_file_bytes: {relative.as_posix()}")
        if len(result.files) + 1 > max_files:
            raise AcquisitionError("depot path exceeds max_files")
        target = dest.joinpath(*relative.parts)
        target.parent.mkdir(parents=True, exist_ok=True)
        if not target.parent.resolve().is_relative_to(dest.resolve()):
            raise AcquisitionError(f"depot path escapes the target: {relative.as_posix()}")
        p4.print_file(depot_file, int(revision), target)
        if target.is_symlink() or not target.is_file():
            raise AcquisitionError(f"p4 print did not produce a regular file for {relative.as_posix()}")
        if os.name != "nt":
            target.chmod(0o755 if "x" in modifiers else 0o644)
        data_size = target.stat().st_size
        if data_size > max_file_bytes:
            raise AcquisitionError(f"file exceeds max_file_bytes: {relative.as_posix()}")
        total += data_size
        if total > max_total_bytes:
            raise AcquisitionError("depot path exceeds max_total_bytes")
        md5 = hashlib.md5(usedforsecurity=False)
        sha256 = hashlib.sha256()
        with target.open("rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                md5.update(chunk)
                sha256.update(chunk)
        digest = str(record.get("digest", "")).lower()
        unverifiable = "k" in modifiers or base_type in UNVERIFIABLE_BASE_TYPES
        verified = bool(digest) and md5.hexdigest() == digest and (size is None or size == data_size)
        if not verified:
            if unverifiable or not digest:
                result.gaps.append({"path": relative.as_posix(), "reason": "perforce_digest_unverified",
                                    "detail": f"type {file_type}"})
            else:
                raise AcquisitionError(f"printed content does not match the server digest: {relative.as_posix()}")
        result.files.append({"path": relative.as_posix(), "depot_file": depot_file, "revision": int(revision),
                             "change": int(record["headChange"]) if str(record.get("headChange", "")).isdigit() else None,
                             "type": file_type, "size": data_size, "sha256": sha256.hexdigest(),
                             "digest_verified": verified})
    if not result.files:
        raise AcquisitionError(f"{depot_path}@{changelist} contains no files", status="REFUSED")
    return result
