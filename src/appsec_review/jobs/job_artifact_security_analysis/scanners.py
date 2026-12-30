"""Pinned scanner command and bounded-output adapters for produced artifacts.

Adapters describe scanners; execution remains delegated to the repository container runtime so
target artifacts are mounted read-only and are never invoked as programs.
"""

from __future__ import annotations

from copy import copy
from dataclasses import dataclass, replace
import hashlib
from itertools import islice
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import sqlite3
import threading
import time
from typing import Any, Mapping
import uuid
import xml.etree.ElementTree as ET

from appsec_review.container_runtime import ContainerExecutor, ExecutionRequest, Mount, load_catalog
from appsec_review.container_runtime.identity import application_runtime_user, grant_runtime_user
from appsec_review import blint_report
from appsec_review.jobs.job_third_party_data_sync.steps.osv_sync import feed as osv_feed
from appsec_review.jobs.job_third_party_data_sync.steps.cve_bin_tool_db_build import (
    database as cve_bin_tool_feed,
)
from appsec_review.jobs.job_third_party_data_sync.steps.grype_db_sync import feed as grype_feed
from appsec_review.machine_faults import raise_machine_fault
from appsec_review.osv_offline import (
    DATABASE_ROOT as OSV_DATABASE_ROOT, ENVIRONMENT as OSV_DB_ENVIRONMENT, offline_database_mounts,
    snapshot_ecosystems,
)
from appsec_review.tool_inputs import osv_ecosystem, osv_missing_ecosystem_gap, osv_reported_no_package_sources
from appsec_review.storage import atomic_bytes, file_sha256
from appsec_review.storage.validation import observed_digest, remember_digest
from appsec_review.provenance import xml_selector
from appsec_review.runtime import execution_safety as safety


def _bounded(value: Any, *, depth: int = 0, truncations: set[str] | None = None) -> Any:
    if truncations is None:
        truncations = set()
    if depth > 8:
        truncations.add("depth")
        return "<depth-limit>"
    if isinstance(value, Mapping):
        if len(value) > 2_000:
            truncations.add("object_members")
        if any(len(str(key)) > 128 for key in value):
            truncations.add("object_key")
        return {str(key)[:128]: _bounded(child, depth=depth + 1, truncations=truncations)
                for key, child in list(value.items())[:2_000]}
    if isinstance(value, list):
        if len(value) > 20_000:
            truncations.add("array_items")
        return [_bounded(child, depth=depth + 1, truncations=truncations) for child in value[:20_000]]
    if isinstance(value, str):
        if len(value) > 65_536:
            truncations.add("string")
        return value[:65_536]
    if value is None or isinstance(value, (bool, int, float)):
        return value
    return str(value)[:4_096]


# cve-bin-tool 3.4 data sources that fetch over the network, disabled by name on every scan. NVD is
# deliberately absent: the snapshot's rows all carry data_source NVD and cve-bin-tool filters reported
# CVEs by disabled source, so naming NVD would silently drop every match, while --offline with
# --update never already keeps the tool from ever instantiating an NVD downloader.
CVE_BIN_TOOL_DISABLED_SOURCES = "CURL,EPSS,GAD,OSV,PURL2CPE,REDHAT,RSD"
CVE_BIN_TOOL_OFFLINE_ARGV = ("--offline", "--update", "never", "--disable-data-source",
                             CVE_BIN_TOOL_DISABLED_SOURCES, "--disable-version-check",
                             "--disable-validation-check")
# Where the verified snapshot directory is bind-mounted read-only; the image's read-only wrapper links
# cve.db and version_map.db from here into the tmpfs cache directory cve-bin-tool insists on.
CVE_BIN_TOOL_DATABASE_MOUNT = "/database"
CVE_BIN_TOOL_DATABASE_ENVIRONMENT = "CVE_BIN_TOOL_DATABASE"
FEED_NAMES = {"grype": "grype", "osv": "osv", "cve_bin_tool": "cve-bin-tool"}


PARSER_BYTE_LIMIT = 64 * 1024 * 1024
# blint writes one metadata document per binary, far larger than its findings (461 MB for a 212 MB
# DLL). This is only the kernel's per-file write ceiling; what is read stays bounded separately.
BLINT_REPORT_FILE_LIMIT = 1024 * 1024 * 1024
_BINARY_STRINGS = Path(__file__).with_name("_binary_strings.py")
_BINARY_STRINGS_TARGET = "/opt/tool/bin/strings"


def _report_object(value: Any, location: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise ValueError(f"{location} must be an object")
    if value.get("error") or value.get("errors"):
        raise ValueError(f"{location} reports an error")
    return value


def _report_list(value: Any, location: str) -> list[Any]:
    if not isinstance(value, list):
        raise ValueError(f"{location} must be an array")
    return value


def _report_id(value: Mapping[str, Any], key: str, location: str) -> None:
    if not isinstance(value.get(key), str) or not value[key].strip():
        raise ValueError(f"{location} requires a nonempty {key}")


def _validate_json_report(capability: str, raw: Any) -> None:
    """Validate native containers before normalization can hide incompatible or omitted records."""
    if capability == "cve_bin_tool":
        for item in _report_list(raw, "cve-bin-tool report"):
            _report_id(_report_object(item, "cve-bin-tool record"), "cve_number", "cve-bin-tool record")
        return
    root = _report_object(raw, f"{capability} report")
    key = {"blint": "findings", "syft": "artifacts", "grype": "matches", "osv": "results"}[capability]
    for item in _report_list(root.get(key), f"{capability}.{key}"):
        item = _report_object(item, f"{capability}.{key} record")
        if capability == "blint":
            _report_id(item, "id", "blint finding")
        elif capability == "syft":
            _report_id(item, "name", "syft artifact")
        elif capability == "grype":
            _report_id(_report_object(item.get("vulnerability"), "grype vulnerability"), "id", "grype vulnerability")
            if "artifact" in item:
                _report_object(item["artifact"], "grype artifact")
        elif capability == "osv":
            for package in _report_list(item.get("packages"), "osv packages"):
                package = _report_object(package, "osv package entry")
                if "package" in package:
                    _report_object(package["package"], "osv package")
                for vulnerability in _report_list(package.get("vulnerabilities"), "osv vulnerabilities"):
                    _report_id(_report_object(vulnerability, "osv vulnerability"), "id", "osv vulnerability")
    if capability == "blint":
        for item in _report_list(root.get("analyzed"), "blint analyzed"):
            _report_id(_report_object(item, "blint analysis"), "report", "blint analysis")


def parse_json(payload: bytes, *, capability: str | None = None) -> Mapping[str, Any]:
    if len(payload) > 64 * 1024 * 1024:
        raise ValueError("scanner JSON exceeds parser byte bound")
    if not payload.strip():
        raise ValueError("scanner JSON output is empty")
    raw = json.loads(payload.decode("utf-8"))
    if capability is not None:
        _validate_json_report(capability, raw)
    truncations: set[str] = set()
    value = _bounded(raw, truncations=truncations)
    return {**(value if isinstance(value, Mapping) else {"records": value}),
            "_parser_truncated": bool(truncations), "_parser_bounds": sorted(truncations),
            "_native_result_count": native_result_count(raw)}


def native_result_count(value: Any) -> int:
    if not isinstance(value, Mapping):
        return len(value) if isinstance(value, list) else 0
    for key in ("findings", "matches", "artifacts"):
        if isinstance(value.get(key), list):
            return len(value[key])
    results = value.get("results")
    if isinstance(results, list):
        return sum(len(package.get("vulnerabilities", []))
                   for result in results if isinstance(result, Mapping)
                   for package in (result["packages"] if isinstance(result.get("packages"), list) else ())
                   if isinstance(package, Mapping)
                   if isinstance(package.get("vulnerabilities", []), list))
    return 0


def parse_spotbugs(payload: bytes) -> Mapping[str, Any]:
    if len(payload) > 64 * 1024 * 1024:
        raise ValueError("SpotBugs XML exceeds parser byte bound")
    root = ET.fromstring(payload.decode("utf-8"))
    if root.tag.rsplit("}", 1)[-1] != "BugCollection":
        raise ValueError("SpotBugs report root must be BugCollection")
    for element in root.iter():
        tag = element.tag.rsplit("}", 1)[-1]
        if tag in {"Error", "MissingClass"} or (
                tag == "Errors" and any(element.get(key, "0") != "0"
                                       for key in ("errors", "missingClasses"))):
            raise ValueError("SpotBugs report contains analysis errors")
    findings = []
    bugs = [element for element in root.iter() if element.tag.rsplit("}", 1)[-1] == "BugInstance"]
    if any(not (bug.get("type") or "").strip() for bug in bugs):
        raise ValueError("SpotBugs BugInstance requires a nonempty type")
    ordinals: dict[str, int] = {}
    for bug in bugs[:20_000]:
        ordinal = ordinals.get(bug.tag, 0)
        ordinals[bug.tag] = ordinal + 1
        source = next((element for element in bug if element.tag.rsplit("}", 1)[-1] == "SourceLine"), None)
        findings.append({"type": bug.get("type"), "category": bug.get("category"),
            "priority": bug.get("priority"), "class": (source.get("classname") if source is not None else None),
            "source": (source.get("sourcepath") if source is not None else None),
            "start": (source.get("start") if source is not None else None),
            "end": (source.get("end") if source is not None else None),
            "_native_selector": xml_selector(bug, ordinal).as_dict()})
    return {"findings": findings, "finding_count": len(findings),
            "finding_count_reported": len(bugs), "_parser_truncated": len(bugs) > 20_000,
            "_native_result_count": len(bugs),
            "_parser_bounds": ["array_items"] if len(bugs) > 20_000 else []}


@dataclass(frozen=True, slots=True)
class ScannerAdapter:
    capability: str
    tool_id: str
    accepted_exit_codes: frozenset[int]
    output_file: str

    @property
    def identity(self) -> str:
        return "undeclared"

    def argv(self, executable: str, artifact_name: str) -> tuple[str, ...]:
        name = PurePosixPath(artifact_name).name
        target = f"/target/{name}"
        if self.capability == "blint":
            # blint writes findings.json and <name>-metadata.json into --reports; see blint_report.
            return (executable, "--no-banner", "--no-error", "--quiet", "--src", target,
                    "--reports", "/scratch")
        if self.capability == "syft":
            return (executable, f"file:{target}", "--output", f"json={self.output_file}")
        if self.capability == "grype":
            return (executable, f"file:{target}", "--output", "json", "--file", self.output_file,
                    "--only-fixed=false")
        if self.capability == "osv":
            # --lockfile selects the extractor by file name; a single-file --recursive scan instead
            # trips osv-scanner's gitignore resolution and finds no package sources.
            return (executable, "scan", "--experimental-offline", "--format", "json", "--output",
                    self.output_file, "--lockfile", target)
        if self.capability == "spotbugs":
            return (executable, "-textui", "-xml:withMessages", "-output", self.output_file, target)
        if self.capability == "cve_bin_tool":
            # argv[0] is the image's read-only wrapper; the policy flags are asserted by the unit tests.
            return (executable, *CVE_BIN_TOOL_OFFLINE_ARGV, "--log", "warning", "--format", "json",
                    "--output-file", self.output_file, target)
        raise ValueError(f"unknown scanner capability: {self.capability}")

    def parse(self, payload: bytes) -> Mapping[str, Any]:
        return (parse_spotbugs(payload) if self.capability == "spotbugs"
                else parse_json(payload, capability=self.capability))


ADAPTERS = {item.capability: item for item in (
    ScannerAdapter("blint", "tool-blint", frozenset({0}), "/scratch/blint-report.json"),
    ScannerAdapter("syft", "tool-syft", frozenset({0}), "/scratch/output.json"),
    ScannerAdapter("grype", "tool-grype", frozenset({0}), "/scratch/output.json"),
    ScannerAdapter("osv", "tool-osv-scanner", frozenset({0, 1}), "/scratch/output.json"),
    ScannerAdapter("spotbugs", "tool-spotbugs", frozenset({0}), "/scratch/output.xml"),
    # Exit 1 is cve-bin-tool's "at least one CVE matched"; its errors exit 3 or 21 and above.
    ScannerAdapter("cve_bin_tool", "tool-cve-bin-tool", frozenset({0, 1}), "/scratch/output.json"),
)}


# An npm installer record (node_modules/.package-lock.json) has the package-lock.json v3 format, but
# syft, grype and osv-scanner select their npm lock parser by the exact file name, and syft's parser
# ignores any lock file under a node_modules directory. The record is therefore presented to them as
# /target/package-lock.json outside every node_modules path, mounted read-only and never rewritten.
INSTALLER_RECORD_PRESENTATION = "appsec-review/npm-installed-record-as-package-lock/1"
INSTALLER_RECORD_ENVIRONMENT: Mapping[str, Mapping[str, str]] = {
    "syft": {"SYFT_JAVASCRIPT_INCLUDE_DEV_DEPENDENCIES": "true"}}
_INSTALLER_RECORD_METADATA = {"format": ".package-lock.json", "manager": "npm",
                              "role": "installed-dependency-record"}


def scanner_input(artifact: Mapping[str, Any], capability: str | None = None) -> Mapping[str, Any] | None:
    """The presented name and environment for a staged installer record, else None."""
    metadata = artifact.get("dependency_metadata")
    if not isinstance(metadata, Mapping) or dict(metadata) != _INSTALLER_RECORD_METADATA:
        return None
    return {"name": "package-lock.json", "presentation": INSTALLER_RECORD_PRESENTATION,
            "environment": dict(INSTALLER_RECORD_ENVIRONMENT.get(capability or "", {}))}


def _execution_token(capability: str, artifact: Mapping[str, Any]) -> str:
    """Keep scanner receipts distinct for equal-content artifacts at different identities."""
    canonical_identity = artifact.get("canonical_identity")
    if not isinstance(canonical_identity, str) or not canonical_identity:
        raise ValueError("scanner artifact canonical identity is required")
    material = f"{canonical_identity}:{artifact.get('sha256')}:{capability}"
    return hashlib.sha256(material.encode()).hexdigest()[:16]


def read_bounded(path: Path, limit: int) -> tuple[bytes, bool]:
    with path.open("rb") as stream:
        payload = stream.read(limit + 1)
    return payload[:limit], len(payload) > limit


def _prepare_blint_report(scratch: Path, output: Path, limit: int) -> tuple[bytes, bool]:
    # The scanner's write window is closed. Bound and validate the native files before the shared
    # assembler can drop malformed entries or eagerly read files using its larger default limit.
    paths = [scratch / name for name in ("findings.json", "reviews.json")
             if (scratch / name).is_file()]
    metadata = list(islice(scratch.glob("*" + blint_report.METADATA_SUFFIX), blint_report.MAX_ITEMS + 1))
    if len(metadata) > blint_report.MAX_ITEMS:
        return b"", True
    total = 0
    for path in paths:
        payload, truncated = read_bounded(path, limit - total)
        total += len(payload)
        if truncated:
            return payload, True
        key = path.stem
        document = _report_object(json.loads(payload), f"blint {path.name}")
        for item in _report_list(document.get(key), f"blint {key}"):
            _report_id(_report_object(item, f"blint {key} record"), "id", f"blint {key} record")
    for path in sorted(metadata):
        payload, truncated = read_bounded(path, blint_report.MAX_METADATA_BYTES)
        if truncated:
            continue  # The assembler names this report in skipped_metadata; the job records the gap.
        document = _report_object(json.loads(payload), f"blint {path.name}")
        if not any(key in document for key in blint_report.METADATA_FIELDS):
            raise ValueError("blint metadata report lacks binary analysis fields")
    blint_report.write(scratch, output)
    return read_bounded(output, limit)


def _stage_cve_bin_tool_database(
    snapshot_directory: Path,
    scratch_root: Path,
    token: str,
    invocation_id: str,
    *,
    runtime_user: str,
    now_epoch: float | None = None,
) -> tuple[Mount, ...]:
    """Stage a verified copy of ``version_map.db`` with a fresh SQLite checker TTL stamp.

    ``cve-bin-tool`` 3.4 instantiates ``VersionSignatureDb("sqlite", ..., 30)`` at ``checkers.sqlite``
    import time regardless of ``--offline --update never``; once ``latest_update_sqlite`` is >= 30 days
    old it runs ``DELETE FROM sqlite`` against ``/database/version_map.db``. Refreshing ``latest_update_sqlite``
    in an invocation-owned copy under ``scratch_root`` keeps the immutable feed snapshot untouched while
    mounting ``/database/cve.db`` and ``/database/version_map.db`` strictly read-only.
    """
    source_cve_db = snapshot_directory / "cve.db"
    source_version_map = snapshot_directory / "version_map.db"
    if not source_cve_db.is_file():
        raise FileNotFoundError(f"cve-bin-tool snapshot missing cve.db: {source_cve_db}")
    if not source_version_map.is_file():
        raise FileNotFoundError(f"cve-bin-tool snapshot missing version_map.db: {source_version_map}")
    staged_root = scratch_root / "cve-bin-tool-databases" / token / invocation_id
    staged_root.mkdir(parents=True, exist_ok=False)
    staged_version_map = staged_root / "version_map.db"
    shutil.copyfile(source_version_map, staged_version_map)
    refreshed_at = float(time.time() if now_epoch is None else now_epoch)
    connection = sqlite3.connect(staged_version_map)
    try:
        connection.execute("PRAGMA journal_mode = DELETE")
        connection.execute("PRAGMA synchronous = FULL")
        with connection:
            connection.execute(
                "CREATE TABLE IF NOT EXISTS latest_update_sqlite (datestamp DATETIME PRIMARY KEY)"
            )
            connection.execute("DELETE FROM latest_update_sqlite")
            connection.execute("INSERT INTO latest_update_sqlite VALUES (?)", (refreshed_at,))
    finally:
        connection.close()
    grant_runtime_user(staged_root, runtime_user, recursive=True)
    return (
        Mount(source_cve_db, f"{CVE_BIN_TOOL_DATABASE_MOUNT}/cve.db", True),
        Mount(staged_version_map, f"{CVE_BIN_TOOL_DATABASE_MOUNT}/version_map.db", True),
    )


_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")


def _link_or_copy_readonly(source: Path, destination: Path) -> None:
    """Hard-link an immutable file into read-only staging; fall back to ``shutil.copyfile`` on ``OSError``."""
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.unlink(missing_ok=True)
    try:
        os.link(source, destination)
    except OSError:
        shutil.copyfile(source, destination)


def _run_relative_posix(run_root: Path, target: Path) -> str:
    try:
        return target.relative_to(run_root).as_posix()
    except ValueError:
        return target.resolve().relative_to(run_root.resolve()).as_posix()


@dataclass
class _CachedScannerRun:
    stdout: bytes
    stderr: bytes
    exit_code: int | None
    timed_out: bool
    truncated: bool
    output_file_missing: bool
    tool_identity: Mapping[str, Any]
    payload_truncated: bool
    file_size_limit_reached: bool
    payload: bytes | None
    receipt_source: Path
    receipt_sha256: str
    native_report_sources: Mapping[str, Path]
    seen_identities: set[str]


class ContainerScannerRunner:
    """Run pinned scanners with one produced artifact mounted read-only as data."""

    def __init__(self, repository_root: Path, run_root: Path, scratch_root: Path, *,
                 osv_memory: str | None = None, blint_memory: str | None = None,
                 parser_input_limit_bytes: int = PARSER_BYTE_LIMIT):
        self.repository_root = repository_root
        self.osv_memory = osv_memory
        self.blint_memory = blint_memory
        self.run_root = run_root
        self.scratch_root = scratch_root
        if type(parser_input_limit_bytes) is not int or parser_input_limit_bytes < 1:
            raise ValueError("scanner parser byte limit must be positive")
        self.parser_input_limit_bytes = min(parser_input_limit_bytes, PARSER_BYTE_LIMIT)
        self.catalog = load_catalog(repository_root)
        self.executor = ContainerExecutor(self.catalog, run_root)
        self._lock = threading.RLock()
        self._identities: dict[str, Mapping[str, Any]] = {}
        self._feeds: dict[str, Mapping[str, Any]] = {}
        self._osv_ecosystems: Mapping[str, Path] = {}
        self._staged_cve_mounts: dict[tuple[Path, str], tuple[Mount, ...]] = {}
        self._dedup_cache: dict[tuple[Any, ...], _CachedScannerRun] = {}

    def _binary_strings_mount(self) -> Mount:
        staged = self.scratch_root / "provisioning" / "strings"
        payload = _BINARY_STRINGS.read_bytes()
        with self._lock:
            if staged.is_symlink() or not staged.is_file() or staged.read_bytes() != payload:
                atomic_bytes(staged, payload)
                staged.chmod(0o555)
        return Mount(staged, _BINARY_STRINGS_TARGET, True, supplied_platform=True)

    def _cve_bin_tool_mounts(
        self,
        snapshot_directory: Path,
        token: str,
        invocation_id: str,
        *,
        runtime_user: str,
    ) -> tuple[Mount, ...]:
        key = (snapshot_directory.resolve(), runtime_user)
        with self._lock:
            cached = self._staged_cve_mounts.get(key)
            if cached is not None and len(cached) == 2:
                cve_mount, version_map_mount = cached
                if (
                    not cve_mount.source.is_symlink()
                    and cve_mount.source.is_file()
                    and not version_map_mount.source.is_symlink()
                    and version_map_mount.source.is_file()
                ):
                    return cached
            mounts = _stage_cve_bin_tool_database(
                snapshot_directory,
                self.scratch_root,
                token,
                invocation_id,
                runtime_user=runtime_user,
            )
            self._staged_cve_mounts[key] = mounts
            return mounts

    def identity(self, capability: str, artifact: Mapping[str, Any]) -> Mapping[str, Any]:
        with self._lock:
            return self._identity_locked(capability, artifact)

    def _identity_locked(self, capability: str, artifact: Mapping[str, Any]) -> Mapping[str, Any]:
        if capability in self._identities:
            return self._identities[capability]
        adapter = ADAPTERS[capability]
        try:
            tool = self.catalog.tool(adapter.tool_id)
            image_id = self.executor.resolve_image(tool)
        except (KeyError, RuntimeError) as exc:
            raise_machine_fault(exc)
            safety.fail(f"artifact image resolution failed: {exc}", action="artifact.image")
            value = {"scanner": adapter.tool_id, "adapter": adapter.identity,
                     "unavailable": f"pinned scanner image unavailable: {type(exc).__name__}: {exc}"}
            self._identities[capability] = value
            return value
        value: dict[str, Any] = {"scanner": adapter.tool_id, "version": tool.version,
            "image": image_id,
            "adapter": adapter.identity, "rules": None}
        if capability in FEED_NAMES:
            feed = FEED_NAMES[capability]
            try:
                if capability == "grype":
                    settings = grype_feed.consumer_settings(self.repository_root, self.run_root)
                    current = grype_feed.verify(settings, expected_image_id=image_id)
                    if current["tool"]["tool_version"] != tool.version:
                        raise ValueError("Grype consumer release differs from the database validator")
                elif capability == "cve_bin_tool":
                    # Pointer, manifest and file hashes, build record, SQLite integrity and the exact
                    # tool release; the NVD snapshot the database derives from joins the provenance.
                    settings = cve_bin_tool_feed.consumer_settings(self.repository_root, self.run_root)
                    current = cve_bin_tool_feed.verify_consumer(settings, tool_version=tool.version)
                else:
                    settings = osv_feed.consumer_settings(self.repository_root, self.run_root)
                    current = osv_feed.verify(settings)
                self._feeds[capability] = current
                if capability == "osv":
                    self._osv_ecosystems = snapshot_ecosystems(Path(str(current["directory"])))
                value["rules"] = {"feed": feed, "snapshot_id": current["snapshot_id"],
                                  "manifest_sha256": current["manifest_sha256"]}
                if capability == "cve_bin_tool":
                    value["rules"]["nvd_snapshot_id"] = current["nvd_snapshot_id"]
            except (OSError, ValueError, KeyError, TypeError, json.JSONDecodeError) as exc:
                raise_machine_fault(exc)
                # A missing or unverifiable snapshot is a named coverage gap on every artifact of the
                # capability (the job records the message), never a scanner failure.
                safety.fail(f"artifact feed integrity failed: {type(exc).__name__}", action="artifact.feed")
                value["unavailable"] = f"verified immutable {feed} database unavailable: {type(exc).__name__}"
                if capability == "osv" and str(exc).startswith("OSV_SCANNER_REVISION_CONFLICT"):
                    value["unavailable"] = "OSV_SCANNER_REVISION_CONFLICT: verified OSV scanner inputs are unavailable"
        self._identities[capability] = value
        return value

    def __call__(self, capability: str, path: Path, artifact: Mapping[str, Any],
                 timeout: int, limit: int) -> Mapping[str, Any]:
        adapter = ADAPTERS[capability]
        identity = self.identity(capability, artifact)
        if identity.get("unavailable"):
            raise RuntimeError(str(identity["unavailable"]))
        tool = self.catalog.tool(adapter.tool_id)
        token = _execution_token(capability, artifact)
        canonical_identity = str(artifact["canonical_identity"])
        invocation_id = uuid.uuid4().hex
        input_name, target_root = path.name, path.parent
        presented = scanner_input(artifact, capability)
        is_target_intake = artifact.get("artifact_origin") == "target-intake"
        if is_target_intake:
            from appsec_review.retrieval.model import normalize_relative_path
            original = normalize_relative_path(str(artifact["target_relative_path"]))
            input_name = PurePosixPath(original).name
        elif presented is not None:
            input_name = str(presented["name"])
        if capability == "osv":
            ecosystem = osv_ecosystem(input_name)
            if ecosystem is not None and ecosystem not in self._osv_ecosystems:
                # osv-scanner would abort with exit 127; record the data-coverage gap instead.
                gap = osv_missing_ecosystem_gap((ecosystem,), f"produced lockfile {input_name}")
                return {"stdout": b"", "stderr": gap.encode(), "exit_code": None, "timed_out": False,
                        "truncated": False, "precondition_gap": gap, "tool_identity": identity,
                        "execution_receipt": None}
        # A tool.toml may allow longer than the central policy in its [execution] section.
        tool_timeout = tool.metadata.get("execution", {}).get("timeout_seconds", tool.timeout_seconds)
        effective_timeout = min(timeout, int(tool_timeout))
        effective_output_bytes = min(limit, tool.output_bytes)
        parser_limit = min(self.parser_input_limit_bytes, PARSER_BYTE_LIMIT)
        raw_sha = artifact.get("sha256")
        dedup_key: tuple[Any, ...] | None = None
        if isinstance(raw_sha, str) and _SHA256_HEX_RE.fullmatch(raw_sha):
            dedup_key = (
                capability,
                raw_sha,
                input_name,
                presented["presentation"] if presented is not None else None,
                tuple(sorted((presented["environment"] if presented is not None else {}).items())),
                {"osv": self.osv_memory, "blint": self.blint_memory}.get(capability),
                effective_timeout,
                effective_output_bytes,
                parser_limit,
                str(identity.get("image") or ""),
                json.dumps(identity.get("rules"), sort_keys=True, separators=(",", ":")),
                id(self.executor),
                id(self.executor.runner),
                id(ContainerExecutor.execute),
            )
            with self._lock:
                cached = self._dedup_cache.get(dedup_key)
                if (
                    cached is not None
                    and canonical_identity not in cached.seen_identities
                    and not cached.receipt_source.is_symlink()
                    and cached.receipt_source.is_file()
                    and all(
                        not src.is_symlink() and src.is_file()
                        for src in cached.native_report_sources.values()
                    )
                ):
                    cached.seen_identities.add(canonical_identity)
                    scratch = self.scratch_root / "containers" / token / invocation_id
                    scratch.mkdir(parents=True, exist_ok=False)
                    receipt_dst = scratch / "execution.json"
                    _link_or_copy_readonly(cached.receipt_source, receipt_dst)
                    remember_digest(self.run_root, receipt_dst, cached.receipt_sha256)
                    native_reports: dict[str, str] = {}
                    for report_name, report_src in cached.native_report_sources.items():
                        report_dst = scratch / report_name
                        _link_or_copy_readonly(report_src, report_dst)
                        native_reports[report_name] = _run_relative_posix(self.run_root, report_dst)
                    scratch.chmod(0o755)
                    cached_response: dict[str, Any] = {
                        "stdout": cached.stdout,
                        "stderr": cached.stderr,
                        "exit_code": cached.exit_code,
                        "timed_out": cached.timed_out,
                        "truncated": cached.truncated,
                        "output_file_missing": cached.output_file_missing,
                        "tool_identity": dict(cached.tool_identity),
                        "payload_truncated": cached.payload_truncated,
                        "file_size_limit_reached": cached.file_size_limit_reached,
                        "native_reports": native_reports,
                        "execution_receipt": {
                            "path": _run_relative_posix(self.run_root, receipt_dst),
                            "sha256": cached.receipt_sha256,
                        },
                    }
                    if cached.payload is not None:
                        cached_response["payload"] = cached.payload
                    return cached_response

        scratch = self.scratch_root / "containers" / token / invocation_id
        scratch.mkdir(parents=True, exist_ok=False)
        mounts: list[Mount] = []
        if is_target_intake:
            target_root = self.scratch_root / "target-inputs" / token
            target_root.mkdir(parents=True, exist_ok=True)
            (target_root / input_name).touch(exist_ok=True)
            mounts.append(Mount(path, f"/target/{input_name}", True))
        elif presented is not None:
            target_root = self.scratch_root / "installer-records" / token
            target_root.mkdir(parents=True, exist_ok=True)
            (target_root / input_name).touch(exist_ok=True)
            mounts.append(Mount(path, f"/target/{input_name}", True))
        environment: dict[str, str] = dict(presented["environment"]) if presented is not None else {}
        memory = None
        if capability == "grype":
            snapshot = self._feeds[capability]
            mounts.append(Mount(Path(str(snapshot["directory"])), "/database", True))
            environment["GRYPE_DB_CACHE_DIR"] = "/database"
        elif capability == "cve_bin_tool":
            snapshot = self._feeds[capability]
            mounts.extend(
                self._cve_bin_tool_mounts(
                    Path(str(snapshot["directory"])),
                    token,
                    invocation_id,
                    runtime_user=application_runtime_user(tool.user),
                )
            )
            mounts.append(self._binary_strings_mount())
            environment[CVE_BIN_TOOL_DATABASE_ENVIRONMENT] = CVE_BIN_TOOL_DATABASE_MOUNT
        elif capability == "osv":
            ecosystem = osv_ecosystem(input_name)
            # Offline mode loads every mounted database into memory: mount only this lockfile's.
            mounts.extend(offline_database_mounts(
                self._osv_ecosystems, () if ecosystem is None else (ecosystem,)))
            environment[OSV_DB_ENVIRONMENT] = OSV_DATABASE_ROOT
            memory = self.osv_memory
        elif capability == "blint":
            memory = self.blint_memory
        tool = replace(tool, timeout_seconds=effective_timeout, output_bytes=effective_output_bytes)
        # Invocation-local policy: concurrent scans never mutate the shared catalog or widen it.
        executor = copy(self.executor)
        executor.catalog = replace(self.catalog, tools={**self.catalog.tools, adapter.tool_id: tool})
        result = executor.execute(ExecutionRequest(adapter.tool_id,
            adapter.argv(tool.executable, input_name), target_root, scratch,
            extra_mounts=tuple(mounts), environment=environment, memory=memory,
            file_size_limit_bytes=BLINT_REPORT_FILE_LIMIT if capability == "blint" else parser_limit,
            accepted_exit_codes=frozenset(adapter.accepted_exit_codes),
            expected_nonzero=lambda code, stdout, stderr: (
                capability == "osv" and osv_reported_no_package_sources(code, stdout + b"\n" + stderr))))
        stdout, stdout_truncated = read_bounded(self.run_root / result.stdout_path, tool.output_bytes)
        stderr, stderr_truncated = read_bounded(self.run_root / result.stderr_path, tool.output_bytes)
        stdout_truncated |= result.stdout_truncated
        stderr_truncated |= result.stderr_truncated
        output = scratch / PurePosixPath(adapter.output_file).name if adapter.output_file else None
        payload: bytes | None = None
        payload_truncated = False
        if (capability == "blint" and not result.timed_out
                and result.exit_code in adapter.accepted_exit_codes):
            assert output is not None
            payload, payload_truncated = _prepare_blint_report(scratch, output, parser_limit)
        elif output is None:
            payload = stdout[:parser_limit]
            payload_truncated = stdout_truncated or len(stdout) > parser_limit
        elif output.is_file():
            payload, payload_truncated = read_bounded(output, parser_limit)
        output_file_missing = (
            output is not None and payload is None and not result.timed_out
            and not (capability == "osv" and osv_reported_no_package_sources(
                result.exit_code, stdout + b"\n" + stderr))
        )
        file_limit_reached = bool(getattr(result, "file_size_limit_reached", False))
        if payload is not None:
            payload_truncated |= file_limit_reached
        native_report_sources: dict[str, Path] = (
            {"findings.json": scratch / "findings.json"}
            if capability == "blint" and not payload_truncated and (scratch / "findings.json").is_file()
            else {}
        )
        receipt_source = self.run_root / result.receipt_path
        receipt_sha256 = observed_digest(self.run_root, receipt_source)
        response: dict[str, Any] = {
            "stdout": stdout,
            "stderr": stderr,
            "exit_code": result.exit_code,
            "timed_out": result.timed_out,
            "truncated": stdout_truncated or stderr_truncated,
            "output_file_missing": output_file_missing,
            "tool_identity": identity,
            "payload_truncated": payload_truncated,
            "file_size_limit_reached": file_limit_reached,
            "native_reports": {
                name: _run_relative_posix(self.run_root, src)
                for name, src in native_report_sources.items()
            },
            "execution_receipt": {"path": result.receipt_path, "sha256": receipt_sha256},
        }
        if payload is not None:
            response["payload"] = payload
        if dedup_key is not None:
            blint_analyzed_ok = True
            if capability == "blint" and payload is not None:
                try:
                    parsed_blint = json.loads(payload)
                    blint_analyzed_ok = isinstance(parsed_blint, Mapping) and bool(parsed_blint.get("analyzed"))
                except (ValueError, UnicodeError):
                    blint_analyzed_ok = False
            cacheable = (
                not result.timed_out
                and not bool(getattr(result, "oom_killed", False))
                and not (stdout_truncated or stderr_truncated)
                and not payload_truncated
                and not file_limit_reached
                and not output_file_missing
                and blint_analyzed_ok
                and (
                    result.exit_code in adapter.accepted_exit_codes
                    or (
                        capability == "osv"
                        and osv_reported_no_package_sources(result.exit_code, stdout + b"\n" + stderr)
                    )
                )
            )
            if cacheable:
                with self._lock:
                    self._dedup_cache[dedup_key] = _CachedScannerRun(
                        stdout=stdout,
                        stderr=stderr,
                        exit_code=result.exit_code,
                        timed_out=result.timed_out,
                        truncated=stdout_truncated or stderr_truncated,
                        output_file_missing=output_file_missing,
                        tool_identity=dict(identity),
                        payload_truncated=payload_truncated,
                        file_size_limit_reached=file_limit_reached,
                        payload=payload,
                        receipt_source=receipt_source,
                        receipt_sha256=receipt_sha256,
                        native_report_sources=dict(native_report_sources),
                        seen_identities={canonical_identity},
                    )
        return response
