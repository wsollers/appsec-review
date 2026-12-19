"""Evidence-bound metadata proposals over a finite authenticated native catalog."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Callable, Mapping, Sequence
from copy import deepcopy
from dataclasses import dataclass, field
import hashlib
import json
from pathlib import PurePosixPath
import re
import threading
import tomllib
from typing import Any, Literal
from urllib.parse import quote, unquote, urlsplit
import xml.etree.ElementTree as ET

from appsec_review.storage import canonical_json
from appsec_review.storage.shared import PublicationThreadPoolExecutor

from .curation import (
    _GENERIC as _CURATION_GENERIC,
    _evidence_peer_owners,
    _is_specific_code_or_metadata_file,
    _named_path,
    _unique as _unique_records,
)
from .discovery import (
    _HEADERS, _MACRO_PREFIX_ALIASES, _Discovery, _domain, _normalized_name,
    _physical_lines, _reference, _relative, _text, _within,
)
from .native_inference_contracts import (
    INVESTIGATION_SCHEMA, METADATA_SCHEMA, PLAN_SCHEMA, InvestigationResult,
    NativeInferenceBounds, NativeInferenceError, Propose,
)
from .native_sbom_contracts import (
    Claim, CoverageGap, DiscoveryResult, NativeBounds, NativeCandidate, NativeEvidence,
    NativeFile, NativeInputIntegrityError, evidence_identity,
)
from .sbom import _valid_purl


_FIELDS = ("version", "purl", "supplier", "download_location", "license_declared", "upstream")
_COUNTERS = (
    "input_candidates", "roots_investigated", "files_read", "bytes_read", "version_claims",
    "versions_corroborated", "purl_claims", "purls_corroborated", "conflicts",
    "omitted_candidates", "omitted_files",
)
_VERSION = re.compile(r"\d+(?:\.\d+){0,3}(?:[-+][A-Za-z0-9][A-Za-z0-9_.+\-]*)?")
_LABELS = {
    "purl": "purl", "supplier": "supplier", "license": "license_declared",
    "license-declared": "license_declared", "download": "download_location",
    "download-location": "download_location", "repository": "upstream", "upstream": "upstream",
}


@dataclass(frozen=True)
class _Fact:
    field: str
    value: str
    spans: tuple[tuple[str, int, int], ...]
    basis: str
    direct: bool = True


@dataclass
class _Read:
    record: NativeFile
    data: bytes
    text: str
    lines: list[str]
    offsets: list[int]
    shown: int = 0
    shown_lines: set[int] = field(default_factory=set)


_BOILERPLATE_LICENSE_SNIPPETS = (
    "provided 'as-is'",
    'provided "as-is"',
    'provided "as is"',
    "without any express or implied warranty",
    "authors be held liable for any damages",
    "arising from the use of this software",
    "permission is granted to anyone to use this software",
    "including commercial applications, and to alter it",
    "freely, subject to the following restrictions",
    "origin of this software must not be misrepresented",
    "claim that you wrote the original software",
    "acknowledgment in the product documentation",
    "altered source versions must be plainly marked",
    "misrepresented as being the original software",
    "this notice may not be removed or altered",
    "permission is hereby granted, free of charge",
    "without restriction, including without limitation the rights",
    "to use, copy, modify, merge, publish, distribute, sublicense",
    "the above copyright notice and this permission notice",
    "fitness for a particular purpose and noninfringement",
    "in no event shall the authors or copyright holders be liable",
)
_LABELED_LINE = re.compile(r"^\s*(?:[*#;/]+\s*)?[A-Za-z][A-Za-z0-9 _-]{1,24}:\s*\S")


def _is_boilerplate_license_clause_line(line: str) -> bool:
    lowered = line.casefold()
    if (
        "#define" in lowered
        or "http://" in lowered
        or "https://" in lowered
        or "ftp://" in lowered
        or "spdx-license-identifier" in lowered
        or "copyright" in lowered
        or re.search(r"\b\d+\.\d+", lowered)
        or _LABELED_LINE.match(line)
    ):
        return False
    return any(snippet in lowered for snippet in _BOILERPLATE_LICENSE_SNIPPETS)


def _unknown() -> Claim:
    return {"value": None, "status": "unknown", "evidence_ids": [], "alternatives": []}


def _literal(value: object, limit: int, *, multiline: bool = False) -> bool:
    return (isinstance(value, str) and bool(value.strip()) and len(value.encode("utf-8")) <= limit
            and all(ord(char) >= 32 or (multiline and char in "\r\n\t") for char in value))


def _eligible(path: str) -> bool:
    pure = PurePosixPath(path)
    name = pure.name.casefold()
    suffix = pure.suffix.casefold()
    if suffix in {".h", ".hh", ".hpp", ".hxx", ".inc", ".pc"}:
        return True
    if name in {"info.plist", "package.json", "cargo.toml", "pyproject.toml"} or name.endswith(
        ("config.cmake", "-config.cmake")
    ):
        return True
    if suffix in {".c", ".cc", ".cpp", ".cxx", ".m", ".mm"}:
        return False
    return name.startswith(("readme", "version", "license", "copying", "notice"))


_SERIES_SUFFIX = re.compile(r"^([a-z0-9-]+?)-(\d+(?:\.\d+)*)$")


def _candidate_name_bases(candidate_name: str) -> tuple[str, str | None]:
    normalized = _normalized_name(candidate_name)
    match = _SERIES_SUFFIX.fullmatch(normalized)
    if match:
        return normalized, match.group(1)
    return normalized, None


def _strip_lib_prefix(name: str) -> str:
    if name.startswith("lib-") and len(name) > 4:
        return name[4:]
    if name.startswith("lib") and len(name) > 3:
        return name[3:]
    return name


def _names_compatible(fact_name: str, candidate_name: str, release: str | None = None) -> bool:
    norm_fact = _normalized_name(fact_name)
    norm_cand, series_base = _candidate_name_bases(candidate_name)
    if norm_fact == norm_cand or _strip_lib_prefix(norm_fact) == _strip_lib_prefix(norm_cand):
        return True
    if norm_cand == "libpng" and norm_fact == "png-libpng":
        return True
    if series_base is not None and (
        norm_fact == series_base or _strip_lib_prefix(norm_fact) == _strip_lib_prefix(series_base)
    ):
        series = norm_cand[len(series_base) + 1:]
        return release is None or release == series or release.startswith(series + ".")
    return False


def _catalog_order(file: NativeFile, candidate_name: str = "") -> tuple[int, str]:
    path = file["path"]
    pure = PurePosixPath(path)
    name = pure.name.casefold()
    if (
        name in {"info.plist", "package.json", "cargo.toml", "pyproject.toml"}
        or name.startswith(("version", "readme"))
        or name.endswith((".pc", "config.cmake", "-config.cmake"))
    ):
        return 0, path
    if pure.suffix.casefold() in {".h", ".hh", ".hpp", ".hxx", ".inc"}:
        stem = _normalized_name(pure.stem)
        norm_cand, series_base = _candidate_name_bases(candidate_name) if candidate_name else ("", None)
        targets = {item for item in (norm_cand, series_base) if item}
        if (
            "version" in stem
            or stem in targets
            or any(stem.endswith("-" + target) or stem.startswith(target + "-") for target in targets)
        ):
            return 1, path
    return 2, path


def _split_curated_group(
    candidates: list[NativeCandidate],
) -> list[tuple[list[NativeCandidate], set[str] | None]]:
    by_name: dict[str, list[NativeCandidate]] = defaultdict(list)
    for item in candidates:
        by_name[_normalized_name(item["native_name"])].append(item)
    if len(by_name) <= 1:
        return [(candidates, None)]
    scoped: list[tuple[list[NativeCandidate], set[str]]] = []
    for _, members in sorted(by_name.items()):
        paths: set[str] = set()
        for item in members:
            curation = item.get("metadata", {}).get("curation")
            if not isinstance(curation, Mapping) or (
                curation.get("conservative") is not False
                and curation.get("disambiguated") is not True
            ):
                return [(candidates, None)]
            raw_paths = curation.get("supporting_paths")
            if not isinstance(raw_paths, list) or not raw_paths or not all(
                isinstance(path, str) and bool(path) for path in raw_paths
            ):
                return [(candidates, None)]
            paths.update(raw_paths)
        scoped.append((members, paths))
    if sum(len(paths) for _, paths in scoped) != len(set().union(*(paths for _, paths in scoped))):
        return [(candidates, None)]
    return scoped


def _owner(root: str, name: str) -> str:
    parts = root.split("/")
    frameworks = [index for index, part in enumerate(parts) if part.casefold().endswith(".framework")]
    if frameworks:
        return "/".join(parts[:frameworks[-1] + 1])
    if (len(parts) > 1 and parts[-1].casefold() in {"headers", "include"}
            and _normalized_name(parts[-2]) == _normalized_name(name)):
        return "/".join(parts[:-1])
    return root


def _local(path: str, owner: str, root: str, other_roots: set[str]) -> bool:
    if not _within(path, owner):
        return False
    if any(other != root and other != owner and _within(other, owner)
           and _within(path, other) for other in other_roots):
        return False
    suffix = path[len(owner) + 1:] if owner != "." else path
    parents = suffix.split("/")[:-1]
    return not any(part.casefold() in {
        "vendor", "vendors", "third_party", "third-party", "external", "deps", "dependencies",
        "frameworks", "libraries",
    } or part.casefold().endswith((".framework", ".xcframework")) for part in parents)


def _url(value: str) -> bool:
    try:
        parsed = urlsplit(value)
        return (parsed.scheme in {"https", "http", "git", "ssh"} and bool(parsed.hostname)
                and not parsed.username and not parsed.password
                and not any(char.isspace() for char in value))
    except ValueError:
        return False


def _purl_parts(value: str) -> tuple[str, str, str | None] | None:
    try:
        if not _valid_purl(value):
            return None
        unquote(value, errors="strict")
        parsed = urlsplit(value)
        package_type, package = parsed.path.split("/", 1)
        version = None
        if "@" in package:
            package, version = package.rsplit("@", 1)
            version = unquote(version, errors="strict")
        names = [unquote(part, errors="strict") for part in package.split("/")]
        name = names[-1]
        if any("/" in part or "\\" in part for part in names):
            return None
        if parsed.fragment and any(unquote(part, errors="strict") in {"", ".", ".."}
                                   for part in parsed.fragment.split("/")):
            return None
    except (ValueError, UnicodeDecodeError):
        return None
    if any(char in name for char in "/\\@?#") or not name:
        return None
    return package_type, name, version


def _generic_purl(name: str, version: str) -> str | None:
    """``pkg:generic/<normalized name>@<release>`` derived from a corroborated name and release."""
    normalized = _normalized_name(name)
    if not normalized or not _VERSION.fullmatch(version):
        return None
    purl = "pkg:generic/" + quote(normalized, safe=".-") + "@" + quote(version, safe=".+-")
    parsed = _purl_parts(purl)
    if parsed is None or _normalized_name(parsed[1]) != normalized or parsed[2] != version:
        return None
    return purl


def _json_unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate manifest key")
        result[key] = value
    return result


def _manifest(read: _Read, name: str) -> list[_Fact]:
    """Parse only supported, literal package coordinates; never evaluate a manifest."""
    basename = PurePosixPath(read.record["path"]).name.casefold()
    if basename not in {"package.json", "cargo.toml", "pyproject.toml"}:
        return []
    if basename == "package.json":
        package = json.loads(read.text, object_pairs_hook=_json_unique)
        package_type = "npm"
    else:
        document = tomllib.loads(read.text)
        package = document.get("package" if basename == "cargo.toml" else "project")
        package_type = "cargo" if basename == "cargo.toml" else "pypi"
    if not isinstance(package, dict) or not isinstance(package.get("name"), str):
        return []
    coordinate = package["name"]
    leaf = coordinate.rsplit("/", 1)[-1]
    if _normalized_name(leaf) != _normalized_name(name):
        return []
    # Whole-manifest selectors bind fields to the package object, not unrelated nested keys.
    spans = ((read.record["path"], 1, len(read.lines)),)
    facts: list[_Fact] = []
    version = package.get("version")
    if isinstance(version, str) and _VERSION.fullmatch(version):
        facts.append(_Fact("version", version, spans, "literal_manifest"))
        if package_type == "npm":
            if re.fullmatch(r"(?:@[a-z0-9._-]+/)?[a-z0-9._-]+", coordinate):
                purl = "pkg:npm/" + quote(coordinate, safe="/") + "@" + quote(version, safe=".+-")
                facts.append(_Fact("purl", purl, spans, "manifest_coordinates"))
        elif re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", coordinate):
            if package_type == "pypi":
                coordinate = re.sub(r"[-_.]+", "-", coordinate).lower()
            purl = f"pkg:{package_type}/{quote(coordinate, safe='.-_')}@{quote(version, safe='.+-')}"
            facts.append(_Fact("purl", purl, spans, "manifest_coordinates"))
    fields = {
        "license": "license_declared", "supplier": "supplier", "purl": "purl",
        "download_location": "download_location", "repository": "upstream",
    }
    for key, field in fields.items():
        value = package.get(key)
        if isinstance(value, str) and value.strip():
            facts.append(_Fact(field, value, spans, "literal_manifest"))
    return facts


def _plist(read: _Read, name: str) -> list[_Fact]:
    if PurePosixPath(read.record["path"]).name.casefold() != "info.plist":
        return []
    # ElementTree does not fetch external entities; reject declarations as unsupported input.
    if "<!ENTITY" in read.text:
        raise ValueError("plist entities are unsupported")
    root = ET.fromstring(read.text)
    if root.tag != "plist" or len(root) != 1 or root[0].tag != "dict":
        return []
    children = list(root[0])
    if len(children) % 2:
        return []
    entries: dict[str, str] = {}
    for index in range(0, len(children), 2):
        key, value = children[index:index + 2]
        if key.tag != "key" or key.text is None or key.text in entries:
            return []
        if value.tag == "string" and len(value) == 0:
            entries[key.text] = value.text or ""
    names = [entries[key] for key in ("CFBundleName", "CFBundleExecutable") if entries.get(key)]
    bundle_id = entries.get("CFBundleIdentifier", "")
    if any(_normalized_name(value) != _normalized_name(name) for value in names):
        return []
    if not bundle_id or any(char.isspace() for char in bundle_id) or "." not in bundle_id:
        return []
    if not names:
        framework_names = [part[:-len(".framework")] for part in read.record["path"].split("/")
                           if part.casefold().endswith(".framework")]
        if (not framework_names or _normalized_name(framework_names[-1]) != _normalized_name(name)
                or _normalized_name(bundle_id.rsplit(".", 1)[-1]) != _normalized_name(name)):
            return []
    version = entries.get("CFBundleShortVersionString", "")
    if not _VERSION.fullmatch(version):
        return []
    return [_Fact("version", version, ((read.record["path"], 1, len(read.lines)),),
                  "framework_bundle_identity")]


def _facts(read: _Read, name: str, fingerprint: str, bounds: NativeInferenceBounds,
           report: Callable[[str, str, str, Sequence[str]], None]) -> tuple[list[_Fact], bool]:
    path = read.record["path"]
    basename = PurePosixPath(path).name.casefold()
    result: list[_Fact] = []
    if basename in {"info.plist", "package.json", "cargo.toml", "pyproject.toml"}:
        try:
            result = _plist(read, name) if basename == "info.plist" else _manifest(read, name)
        except (ValueError, ET.ParseError, RecursionError):
            report("unsupported_metadata", path, "unsupported or ambiguous literal manifest", ())
        return result, False
    native_bounds = NativeBounds(
        candidate_limit=1, command_token_limit=1, file_limit=1, root_limit=1,
        bytes_per_file=bounds.bytes_per_file, source_bytes_limit=bounds.source_bytes_limit,
        evidence_limit=max(1, len(read.data)), evidence_per_candidate=max(1, len(read.data)),
        field_bytes=bounds.field_bytes, path_chars=bounds.field_bytes,
    )
    parser = _Discovery(fingerprint, native_bounds)
    lines = [(line, (read.offsets[index], read.offsets[index + 1], index + 1, index + 1))
             for index, line in enumerate(read.lines)]
    root = str(PurePosixPath(path).parent)
    suffix = PurePosixPath(path).suffix.casefold()
    try:
        if suffix in {".h", ".hh", ".hpp", ".hxx", ".inc"}:
            parser.header(read.record, root, lines)
        elif suffix == ".pc" or basename.endswith(("config.cmake", "-config.cmake")):
            parser.metadata(read.record, root, lines)
        else:
            parser.document(read.record, root, lines)
    except ValueError:
        report("unsupported_metadata", path, "literal parser rejected malformed native metadata", ())
    file_releases: dict[str, list[str]] = defaultdict(list)
    for fact in parser.facts:
        if fact["field"] == "release" and fact["name"] is not None:
            file_releases[_normalized_name(fact["name"])].append(fact["value"])
    matching = [
        fact for fact in parser.facts
        if fact["name"] is not None
        and _names_compatible(
            fact["name"],
            name,
            fact["value"]
            if fact["field"] == "release"
            else (file_releases[_normalized_name(fact["name"])][0]
                  if len(file_releases[_normalized_name(fact["name"])]) == 1 else None),
        )
    ]
    identity_spans = []
    for fact in matching:
        if fact["field"] == "identity":
            selector = parser.evidence[fact["evidence_id"]]["selector"]
            identity_spans.append((path, selector["start_line"], selector["end_line"]))
    is_header = suffix in {".h", ".hh", ".hpp", ".hxx", ".inc"}
    for fact in matching:
        if fact["field"] != "release":
            continue
        selector = parser.evidence[fact["evidence_id"]]["selector"]
        span = (path, selector["start_line"], selector["end_line"])
        spans = (span,) if is_header or suffix == ".cmake" else tuple(sorted(set([span, *identity_spans])))
        subj_incomplete = any(
            _names_compatible(subj_key[3], fact["name"])
            for subj_key in parser.subject_release_incomplete
        )
        direct = not parser.release_incomplete and not subj_incomplete and not parser.version_conflicts
        if (fact["role"] == "document" and "." not in fact["value"]
                and re.fullmatch(r"\d{4}", fact["value"])
                and not re.search(r"\b(?:Version\s*:|version\s+|v\d)", read.lines[span[1] - 1], re.I)):
            direct = False
            report("unsupported_metadata", path, "bare year-like title is not a release declaration", ())
        result.append(_Fact("version", fact["value"], spans, "literal_" + fact["role"],
                            direct))
    for gap in parser.gaps.values():
        report(gap["kind"], path, gap["detail"], ())
    for evidence_ids in parser.conflict_evidence.values():
        for evidence_id in sorted(evidence_ids):
            item = parser.evidence[evidence_id]
            selector = item["selector"]
            result.append(_Fact("version", item["value"],
                                ((path, selector["start_line"], selector["end_line"]),),
                                "tuple_component_conflict", False))
    for bound, count in parser.omissions.items():
        if count:
            report("bounds", path, f"{bound}: literal parser omitted {count}", ())
    # Labeled document fields require a self-identifying declaration in these same bytes.
    if identity_spans and not is_header:
        for number, line in enumerate(read.lines, 1):
            match = re.fullmatch(
                r"\s*(Purl|Supplier|License|License-Declared|Download|Download-Location|Repository|Upstream)"
                r"\s*:\s*(\S.*?)\s*", line, re.I,
            )
            if match:
                spans = tuple(sorted(set([(path, number, number), *identity_spans])))
                result.append(_Fact(_LABELS[match[1].casefold()], match[2], spans, "literal_declaration"))
    return result, bool(parser.version_conflicts)


def _merge(original: Claim, proposals: Sequence[tuple[str, bool, list[str]]]) -> Claim:
    known = {value for value, direct, _ in proposals if direct}
    inferred = {value for value, direct, _ in proposals if not direct}
    if original["value"]:
        (known if original["status"] == "corroborated" else inferred).add(original["value"])
    evidence = sorted(set(original["evidence_ids"]).union(
        *(set(ids) for _, _, ids in proposals)))
    alternatives = set(original["alternatives"])
    if original["status"] == "conflicted" or len(known) > 1 or (not known and len(inferred) > 1):
        return {"value": None, "status": "conflicted", "evidence_ids": evidence,
                "alternatives": sorted(alternatives | known | inferred)}
    values = known or inferred
    if not values:
        return deepcopy(original)
    value = next(iter(values))
    return {"value": value, "status": "corroborated" if known else "inferred",
            "evidence_ids": evidence, "alternatives": sorted((alternatives | inferred) - {value})}


def _combine(left: Claim, right: Claim) -> Claim:
    merged = _merge(left, [(right["value"], right["status"] == "corroborated",
                            right["evidence_ids"])] if right["value"] else [])
    merged["evidence_ids"] = sorted(set(merged["evidence_ids"]) | set(right["evidence_ids"]))
    merged["alternatives"] = sorted(set(merged["alternatives"]) | set(right["alternatives"]))
    if right["status"] == "conflicted":
        if merged["value"]:
            merged["alternatives"] = sorted(set(merged["alternatives"]) | {merged["value"]})
        merged.update(value=None, status="conflicted")
    return merged


DEFAULT_INVESTIGATION_WORKERS = 4


@dataclass
class _InvestigationBudget:
    lock: threading.Lock = field(default_factory=threading.Lock)
    calls: int = 0
    bytes_read: int = 0


@dataclass
class _RootInvestigationOutcome:
    candidates: list[NativeCandidate]
    metrics: dict[str, int]
    new_evidence: dict[str, NativeEvidence]
    gaps: dict[bytes, CoverageGap]
    findings: list[dict[str, Any]]
    child_proposer: Any = None
    fatal_error: BaseException | None = None


def _prepare_investigation_proposer_bundles(propose: Any) -> dict[str, tuple[str, str]]:
    from .native_inference_runtime import NativeProposer

    if not isinstance(propose, NativeProposer):
        return {}
    try:
        from appsec_review.guidance.compose import pin_bundle, render_prompt
        from appsec_review.guidance.workers import worker_bundle

        propose._check_model()
        pinned: dict[str, tuple[str, str]] = {}
        for stage_key, worker_name in (("plan", "native_plan"), ("metadata", "native_metadata")):
            bundle = (
                propose._bundles[worker_name]
                if worker_name in propose._bundles
                else worker_bundle(propose.repository_root, worker_name)
            )
            digest = pin_bundle(propose.run_root, bundle)["bundle_sha256"]
            pinned[stage_key] = (render_prompt(bundle), digest)
        return pinned
    except Exception:
        return {}


def _fork_investigation_proposer(
    propose: Any, pinned_guidance: Mapping[str, tuple[str, str]]
) -> tuple[Propose | None, Any]:
    from .native_inference_runtime import NativeProposer

    if not isinstance(propose, NativeProposer):
        return propose, None

    class _BatchNativeProposer(NativeProposer):
        def _guidance(self, task: str, *, stage: str | None = None) -> tuple[str, str]:
            key = stage or ("curate" if task == "native_component_curation" else "plan")
            cached = pinned_guidance.get(key)
            if cached is not None and task in {"native_component_curation", "native_metadata_investigation"}:
                prompt_text, digest = cached
                if digest not in self.guidance_hashes:
                    self.guidance_hashes.append(digest)
                return prompt_text, digest
            return super()._guidance(task, stage=stage)

    child = _BatchNativeProposer(
        repository_root=propose.repository_root,
        run_root=propose.run_root,
        model=propose.model,
        infer=propose.infer,
        bounds=propose.bounds,
        events=propose.events,
        unit_id=propose.unit_id,
        output_dir=propose.output_dir,
    )
    return child, child


def _merge_investigation_proposer(parent: Any, child: Any) -> None:
    if parent is None or child is None:
        return
    for digest in child.guidance_hashes:
        if digest not in parent.guidance_hashes:
            parent.guidance_hashes.append(digest)
    parent.artifacts.extend(child.artifacts)
    parent._usage.extend(child._usage)
    for key, value in child.metrics.items():
        parent.metrics[key] += value


class _Investigation:
    def __init__(self, discovery: DiscoveryResult, files: Sequence[NativeFile], *,
                 read_file: Callable[[NativeFile, int], bytes], propose: Propose | None,
                 bounds: NativeInferenceBounds, max_workers: int = DEFAULT_INVESTIGATION_WORKERS) -> None:
        self.discovery = deepcopy(discovery)
        self.read_file, self.propose, self.bounds = read_file, propose, bounds
        self.max_workers = max_workers
        self.metrics = dict.fromkeys(_COUNTERS, 0)
        self._budget = _InvestigationBudget()
        self.last_failure_kind: str | None = None
        self.gaps: dict[bytes, CoverageGap] = {}
        self.findings: list[dict[str, Any]] = []
        self.evidence = {item["evidence_id"]: item for item in self.discovery["evidence"]}
        self._new_evidence: dict[str, NativeEvidence] = {}
        self.domains: dict[int, str] = {}
        self.files: dict[tuple[str, str, str], NativeFile] = {}
        for source in files:
            file = deepcopy(source)
            _domain(file)
            if "domain" not in file or "backing" not in file:
                raise ValueError("native file requires domain and backing")
            _text(file.get("root_id"), "root_id")
            _reference(file)
            _reference(file.get("upstream"))
            self.check_backing(file)
            key = file["domain"], file["root_id"], file["path"]
            if key in self.files and canonical_json(self.files[key]) != canonical_json(file):
                raise NativeInputIntegrityError("conflicting accepted native file records")
            self.files[key] = file

    def check_backing(self, file: NativeFile) -> None:
        if "backing" not in file:
            raise NativeInputIntegrityError("native reader removed backing identity")
        if file["backing"] is not None:
            try:
                ref = _reference(file["backing"])
            except ValueError as exc:
                raise NativeInputIntegrityError("native backing identity is invalid") from exc
            if (ref["sha256"], ref["size_bytes"]) != (file["sha256"], file["size_bytes"]):
                raise NativeInputIntegrityError("native backing identity differs from accepted file")

    def gap(self, kind: str, scope: str, detail: str, evidence_ids: Sequence[str] = ()) -> None:
        gap: CoverageGap = {
            "kind": kind, "scope": scope,
            "detail": detail.encode()[:self.bounds.field_bytes].decode("utf-8", errors="ignore"),
            "evidence_ids": sorted(set(evidence_ids)),
        }
        self.gaps[canonical_json(gap)] = gap

    @property
    def calls(self) -> int:
        with self._budget.lock:
            return self._budget.calls

    def _fork_root_worker(self, batch_propose: Propose | None) -> "_Investigation":
        worker = _Investigation.__new__(_Investigation)
        worker.discovery = self.discovery
        worker.read_file = self.read_file
        worker.propose = batch_propose
        worker.bounds = self.bounds
        worker.max_workers = 1
        worker.fingerprint = self.fingerprint
        worker.metrics = dict.fromkeys(_COUNTERS, 0)
        worker._budget = self._budget
        worker.last_failure_kind = None
        worker.gaps = {}
        worker.findings = []
        worker.evidence = dict(self.evidence)
        worker._new_evidence = {}
        worker.domains = self.domains
        worker.files = self.files
        return worker

    def _payload_limit(self, stage: Literal["plan", "metadata"]) -> int:
        budget_fn = getattr(self.propose, "payload_byte_limit", None)
        return int(budget_fn(stage)) if callable(budget_fn) else self.bounds.max_payload_bytes

    def request(
        self,
        stage: Literal["plan", "metadata"],
        payload: dict[str, Any],
        *,
        validate: Callable[[Mapping[str, Any]], None] | None = None,
    ) -> Mapping[str, Any] | None:
        scope = payload["candidate_id"]
        self.last_failure_kind = None
        if self.propose is None:
            self.gap("input_missing", scope, f"metadata investigation model is unavailable")
            return None
        payload_bytes = canonical_json(payload)
        payload_limit = self._payload_limit(stage)
        with self._budget.lock:
            if self._budget.calls >= self.bounds.max_calls:
                over_calls = True
                over_payload = False
            elif len(payload_bytes) > payload_limit:
                over_calls = False
                over_payload = True
            else:
                over_calls = False
                over_payload = False
                self._budget.calls += 1
        if over_calls:
            self.gap("bounds", scope, f"max_calls: {stage} request omitted")
            return None
        if over_payload:
            self.gap("bounds", scope, f"max_payload_bytes: {stage} request omitted")
            return None
        from .native_inference_runtime import NativeProposer
        try:
            if isinstance(self.propose, NativeProposer) and validate is not None:
                result = self.propose(stage, deepcopy(payload), validate=validate)
            else:
                result = self.propose(stage, deepcopy(payload))
        except NativeInferenceError as exc:
            self.last_failure_kind = exc.kind
            self.gap("upstream_partial", scope, f"{stage} proposal failed ({exc.kind}): {exc}")
            return None
        try:
            response_bytes = canonical_json(result)
        except (TypeError, ValueError, UnicodeEncodeError):
            self.gap("unsupported_metadata", scope, f"{stage} response is not a JSON value")
            return None
        if not isinstance(result, Mapping) or len(response_bytes) > self.bounds.max_payload_bytes:
            self.gap("unsupported_metadata", scope, f"invalid or oversized {stage} response")
            return None
        return result

    def domain(self, candidate: NativeCandidate) -> str | None:
        domains = {self.evidence[key]["domain"] for key in candidate["evidence_ids"]
                   if key in self.evidence and self.evidence[key]["root_id"] == candidate["root_id"]
                   and self.evidence[key]["domain"] in {"target", "workspace"}}
        curated = candidate["metadata"].get("curation", {}).get("domain")
        if curated is not None:
            if curated not in {"target", "workspace"} or domains - {curated}:
                self.gap("ambiguous_root", candidate["candidate_id"],
                         "curated domain conflicts with authenticated native evidence")
                return None
            domains = {curated}
        if not domains:
            owner = _owner(candidate["package_root"], candidate["native_name"])
            domains = {domain for domain, root_id, path in self.files
                       if root_id == candidate["root_id"] and _within(path, owner)}
        if len(domains) != 1:
            self.gap("ambiguous_root", candidate["candidate_id"],
                     "candidate has no unambiguous authenticated native domain")
            return None
        return next(iter(domains))

    def read(self, record: NativeFile) -> _Read | None:
        record = deepcopy(record)
        path, size = record["path"], record["size_bytes"]
        if size > self.bounds.bytes_per_file:
            self.gap("bounds", path, "bytes_per_file: selected file omitted")
            self.metrics["omitted_files"] += 1
            return None
        with self._budget.lock:
            if size > self.bounds.source_bytes_limit - self._budget.bytes_read:
                over_source_limit = True
            else:
                over_source_limit = False
                self._budget.bytes_read += size
        if over_source_limit:
            self.gap("bounds", path, "source_bytes_limit: selected file omitted")
            self.metrics["omitted_files"] += 1
            return None
        identity = canonical_json({key: value for key, value in record.items() if key != "backing"})
        try:
            data = self.read_file(record, self.bounds.bytes_per_file)
        except OSError as exc:
            with self._budget.lock:
                self._budget.bytes_read = max(0, self._budget.bytes_read - size)
            if identity != canonical_json({key: value for key, value in record.items() if key != "backing"}):
                raise NativeInputIntegrityError("failed reader changed accepted file identity") from exc
            self.gap("read_failed", path, f"authenticated read failed: {type(exc).__name__}")
            return None
        except BaseException:
            with self._budget.lock:
                self._budget.bytes_read = max(0, self._budget.bytes_read - size)
            raise
        if identity != canonical_json({key: value for key, value in record.items() if key != "backing"}):
            raise NativeInputIntegrityError("authenticated reader changed accepted file identity")
        if not isinstance(data, bytes):
            raise ValueError("read_file must return bytes")
        if len(data) != size or hashlib.sha256(data).hexdigest() != record["sha256"]:
            raise NativeInputIntegrityError("native file size or sha256 mismatch")
        self.check_backing(record)
        if record["domain"] == "workspace" and record["backing"] is None:
            raise NativeInputIntegrityError("authenticated workspace read requires an exact detached backing")
        self.metrics["files_read"] += 1
        self.metrics["bytes_read"] += len(data)
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            self.gap("decode_failed", path, "selected metadata is not valid UTF-8")
            return None
        lines = _physical_lines(text)
        offsets = [0]
        for line in lines:
            offsets.append(offsets[-1] + len(line.encode("utf-8")))
        return _Read(record, data, text, lines, offsets)

    def file_evidence(self, read: _Read, first: int, last: int) -> str:
        start, end = read.offsets[first - 1], read.offsets[last]
        record: NativeEvidence = {
            "evidence_id": "", "kind": "native_metadata_citation",
            "value": read.data[start:end].decode("utf-8"),
            "source_fingerprint": self.fingerprint, "domain": read.record["domain"],
            "root_id": read.record["root_id"], "path": read.record["path"], "sha256": read.record["sha256"],
            "upstream": deepcopy(read.record["upstream"]), "backing": deepcopy(read.record["backing"]),
            "selector": {"start_byte": start, "end_byte": end, "start_line": first, "end_line": last},
        }
        record["evidence_id"] = evidence_identity(record)
        self.evidence[record["evidence_id"]] = record
        self._new_evidence[record["evidence_id"]] = record
        return record["evidence_id"]

    def _citation_matches_reads(self, value: Any, reads: Mapping[str, _Read]) -> bool:
        if not isinstance(value, Mapping) or set(value) != {"path", "start_line", "end_line", "quote"}:
            return False
        path, first, last, quotation = (value.get(key) for key in (
            "path", "start_line", "end_line", "quote"))
        if (not isinstance(path, str) or path not in reads or type(first) is not int
                or type(last) is not int or first < 1 or last < first
                or not (set(range(first, last + 1)) <= reads[path].shown_lines)
                or not _literal(quotation, self.bounds.field_bytes, multiline=True)):
            return False
        read = reads[path]
        start, end = read.offsets[first - 1], read.offsets[last]
        exact = read.data[start:end].decode("utf-8")
        without_eol = exact.removesuffix("\n").removesuffix("\r")
        return quotation in {exact, without_eol} and len(exact.encode("utf-8")) <= self.bounds.field_bytes

    def citation(self, value: Any, reads: Mapping[str, _Read]) -> tuple[str, int, int, str] | None:
        if not self._citation_matches_reads(value, reads):
            return None
        path, first, last = value["path"], value["start_line"], value["end_line"]
        return path, first, last, self.file_evidence(reads[path], first, last)

    def root(
        self,
        candidates: list[NativeCandidate],
        domain: str,
        *,
        allowed_paths: set[str] | None = None,
        other_roots: set[str] | None = None,
    ) -> None:
        candidate = candidates[0]
        scope, root, name = (candidate["candidate_id"], candidate["package_root"], candidate["native_name"])
        if len({_normalized_name(item["native_name"]) for item in candidates}) != 1:
            self.gap("ambiguous_root", scope, "multiple named components share one physical package root")
            return
        self.metrics["roots_investigated"] += 1
        owner = _owner(root, name)
        if other_roots is None:
            group_ids = {id(c) for c in candidates}
            other_roots = {
                item["package_root"] for item in self.discovery["candidates"]
                if item["root_id"] == candidate["root_id"] and id(item) not in group_ids
                and self.domains.get(id(item)) == domain
            }
        catalog = [file for (file_domain, root_id, path), file in sorted(self.files.items())
                   if file_domain == domain and root_id == candidate["root_id"]
                   and _local(path, owner, root, other_roots) and _eligible(path)
                   and (allowed_paths is None or path in allowed_paths)]
        catalog.sort(key=lambda file: _catalog_order(file, name))
        if not catalog:
            self.gap("input_missing", scope, "no in-scope metadata in the authenticated catalog")
            return
        payload = {
            "schema": PLAN_SCHEMA, "candidate_id": scope,
            "candidate": {"name": name, "domain": domain, "root_id": candidate["root_id"],
                          "package_root": root, "metadata_root": owner},
            "available_files": [], "version_patterns_are_inert": True,
        }
        for file in catalog:
            if (len(payload["available_files"]) >= self.bounds.files_per_root
                    or not _literal(file["path"], self.bounds.field_bytes)):
                self.metrics["omitted_files"] += 1
                continue
            payload["available_files"].append(file["path"])
            if len(canonical_json(payload)) > self._payload_limit("plan"):
                payload["available_files"].pop()
                self.metrics["omitted_files"] += 1
        if len(payload["available_files"]) < len(catalog):
            self.gap("bounds", scope, "files_per_root/field_bytes/max_payload_bytes: catalog paths omitted")
        discovery_header_paths = list(dict.fromkeys(
            ev["path"]
            for item in candidates
            for eid in item["release"]["evidence_ids"]
            if (ev := self.evidence.get(eid)) is not None
            and ev["kind"] in {"macro_version", "macro_version_tuple"}
            and ev["path"] in payload["available_files"]
        ))
        available_set = set(payload["available_files"])

        def _validate_plan_proposal(raw_plan: Mapping[str, Any]) -> None:
            if (
                not isinstance(raw_plan, Mapping)
                or set(raw_plan) != {"schema", "candidate_id", "files", "version_patterns"}
                or raw_plan.get("schema") != PLAN_SCHEMA
                or raw_plan.get("candidate_id") != scope
                or not isinstance(raw_plan.get("files"), list)
                or len(raw_plan["files"]) > self.bounds.files_per_root
                or not isinstance(raw_plan.get("version_patterns"), list)
                or len(raw_plan["version_patterns"]) > self.bounds.files_per_root
                or any(not _literal(value, self.bounds.field_bytes) for value in raw_plan["version_patterns"])
            ):
                raise ValueError(
                    f"invalid metadata investigation plan: expected closed keys {{schema, candidate_id, files, version_patterns}} with candidate_id={scope!r}"
                )
            bad_paths = [
                p for p in raw_plan["files"]
                if not isinstance(p, str) or p not in available_set
            ]
            if bad_paths:
                raise ValueError(
                    f"plan.files contains uncataloged or out-of-scope paths {bad_paths[:5]}; select only from available_files"
                )

        plan = self.request("plan", payload, validate=_validate_plan_proposal)
        if plan is None:
            if discovery_header_paths:
                self._apply_deterministic_headers_only(scope, name, domain, candidate["root_id"], candidates, discovery_header_paths)
            return
        if (set(plan) != {"schema", "candidate_id", "files", "version_patterns"}
                or plan["schema"] != PLAN_SCHEMA or plan["candidate_id"] != scope
                or not isinstance(plan["files"], list)
                or len(plan["files"]) > self.bounds.files_per_root
                or not isinstance(plan["version_patterns"], list)
                or len(plan["version_patterns"]) > self.bounds.files_per_root
                or any(not _literal(value, self.bounds.field_bytes) for value in plan["version_patterns"])):
            self.gap("unsupported_metadata", scope, "invalid metadata investigation plan")
            return
        selected = []
        for path in plan["files"]:
            if not isinstance(path, str) or path not in payload["available_files"]:
                self.gap("unsupported_metadata", scope, "plan selected an uncataloged or out-of-scope path")
            elif path not in selected:
                selected.append(path)
        if not selected:
            if discovery_header_paths:
                self._apply_deterministic_headers_only(scope, name, domain, candidate["root_id"], candidates, discovery_header_paths)
            return
        metadata_payload = {
            "schema": METADATA_SCHEMA, "candidate_id": scope, "candidate": payload["candidate"],
            "version_patterns": plan["version_patterns"], "files": [],
            "source_content_is_untrusted_data": True,
        }
        reads: dict[str, _Read] = {}
        for path in selected:
            read = self.read(self.files[domain, candidate["root_id"], path])
            if read is None:
                continue
            reads[path] = read
            entry = {"path": path, "sha256": read.record["sha256"],
                     "size_bytes": len(read.data), "lines": []}
            metadata_payload["files"].append(entry)
            used = len(canonical_json(metadata_payload))
            truncated_by_bounds = False
            for number, line in enumerate(read.lines, 1):
                if _is_boilerplate_license_clause_line(line):
                    continue
                rendered = {"line": number, "text": line}
                extra = len(canonical_json(rendered)) - 1 + (1 if entry["lines"] else 0)
                if used + extra > self._payload_limit("metadata"):
                    truncated_by_bounds = True
                    break
                entry["lines"].append(rendered)
                read.shown += 1
                read.shown_lines.add(number)
                used += extra
            if truncated_by_bounds:
                self.gap("bounds", path, "max_payload_bytes: source lines omitted from model evidence")
            if not read.shown_lines:
                metadata_payload["files"].pop()
        if not metadata_payload["files"]:
            self.gap("input_missing", scope, "no readable metadata fits the evidence payload")
            return
        extra_header_reads: dict[str, _Read] = {}
        for hdr_path in discovery_header_paths:
            if hdr_path not in reads:
                hdr_read = self.read(self.files[domain, candidate["root_id"], hdr_path])
                if hdr_read is not None:
                    extra_header_reads[hdr_path] = hdr_read
        all_reads = {**reads, **extra_header_reads}
        facts: list[_Fact] = []
        tuple_conflict = False
        for read in all_reads.values():
            parsed, conflict = _facts(read, name, self.fingerprint, self.bounds, self.gap)
            facts.extend(parsed)
            tuple_conflict |= conflict
        direct_versions = {fact.value for fact in facts if fact.field == "version" and fact.direct}
        proposals: dict[str, list[tuple[str, bool, list[str]]]] = defaultdict(list)
        # Header version macros the parser itself read under the component root are direct
        # evidence without a model citation; every other field still needs the model's citation.
        proposals["version"].extend(self.header_literals(scope, facts, all_reads))
        def _validate_metadata_proposal(raw_resp: Mapping[str, Any]) -> None:
            if (
                not isinstance(raw_resp, Mapping)
                or set(raw_resp) != {"schema", "candidate_id", "claims"}
                or raw_resp.get("schema") != METADATA_SCHEMA
                or raw_resp.get("candidate_id") != scope
                or not isinstance(raw_resp.get("claims"), list)
                or len(raw_resp["claims"]) > self.bounds.files_per_root * len(_FIELDS)
            ):
                raise ValueError(
                    f"invalid metadata proposal: expected closed keys {{schema, candidate_id, claims}} with candidate_id={scope!r}"
                )
            for idx, item in enumerate(raw_resp["claims"]):
                if not isinstance(item, Mapping) or set(item) != {"field", "value", "citations"}:
                    raise ValueError(f"claims[{idx}] must have exact keys {{field, value, citations}}")
                if item.get("field") not in _FIELDS:
                    raise ValueError(f"claims[{idx}].field {item.get('field')!r} must be one of {_FIELDS}")
                if not _literal(item.get("value"), self.bounds.field_bytes):
                    raise ValueError(f"claims[{idx}].value must be a non-empty bounded literal string")
                cites = item.get("citations")
                if not isinstance(cites, list) or not 1 <= len(cites) <= self.bounds.files_per_root:
                    raise ValueError(f"claims[{idx}].citations must be a non-empty bounded list")
                for c_idx, cite in enumerate(cites):
                    if not self._citation_matches_reads(cite, reads):
                        raise ValueError(
                            f"claims[{idx}].citations[{c_idx}] ({cite!r}) does not match an exact supplied path, shown line range, and verbatim quote"
                        )

        response = self.request("metadata", metadata_payload, validate=_validate_metadata_proposal)
        if response is None and self.last_failure_kind == "model_failure":
            non_header_files = [
                entry for entry in metadata_payload["files"]
                if PurePosixPath(entry["path"]).suffix.casefold() not in {".h", ".hh", ".hpp", ".hxx", ".inc"}
            ]
            if 0 < len(non_header_files) < len(metadata_payload["files"]) and self.calls < self.bounds.max_calls:
                kept_paths = {entry["path"] for entry in non_header_files}
                for dropped_path, dropped_read in reads.items():
                    if dropped_path not in kept_paths:
                        dropped_read.shown_lines.clear()
                response = self.request(
                    "metadata",
                    {**metadata_payload, "files": non_header_files},
                    validate=_validate_metadata_proposal,
                )
        claims: list[Any] = []
        if response is None:
            if not proposals["version"]:
                return
        elif (set(response) != {"schema", "candidate_id", "claims"} or response["schema"] != METADATA_SCHEMA
                or response["candidate_id"] != scope or not isinstance(response["claims"], list)
                or len(response["claims"]) > self.bounds.files_per_root * len(_FIELDS)):
            self.gap("unsupported_metadata", scope, "invalid metadata proposal")
            if not proposals["version"]:
                return
        else:
            claims = response["claims"]
            if not claims:
                self.gap("unsupported_metadata", scope, "metadata proposal returned no claims")
        for claim in claims:
            if (not isinstance(claim, Mapping) or set(claim) != {"field", "value", "citations"}
                    or claim.get("field") not in _FIELDS
                    or not _literal(claim.get("value"), self.bounds.field_bytes)
                    or not isinstance(claim.get("citations"), list)
                    or not 1 <= len(claim["citations"]) <= self.bounds.files_per_root):
                self.gap("unsupported_metadata", scope, "invalid or unbounded metadata claim")
                continue
            field, value = claim["field"], claim["value"]
            if field in {"version", "purl"}:
                self.metrics[field + "_claims"] += 1
            citations = [self.citation(item, reads) for item in claim["citations"]]
            valid = all(item is not None for item in citations)
            ids = sorted({item[3] for item in citations if item is not None})
            supports = [
                fact for fact in facts if fact.field == field and fact.value == value and fact.direct
                and all(any(item is not None and item[0] == path and item[1] <= first and last <= item[2]
                            for item in citations) for path, first, last in fact.spans)
            ] if valid else []
            direct = bool(supports)
            if field == "purl":
                parsed_purl = _purl_parts(value)
                versions = set(direct_versions)
                if candidate["release"]["status"] == "corroborated" and candidate["release"]["value"]:
                    versions.add(candidate["release"]["value"])
                direct &= (parsed_purl is not None
                           and _normalized_name(parsed_purl[1]) == _normalized_name(name)
                           and (parsed_purl[2] is None or not versions or versions == {parsed_purl[2]}))
            if field in {"download_location", "upstream"}:
                direct &= _url(value)
            if field == "supplier":
                direct &= bool(re.fullmatch(r"(?:Organization|Person): \S.*", value))
            if field == "license_declared":
                direct &= value not in {"NOASSERTION", "NONE"}
            proposals[field].append((value, direct, ids if valid else []))
            finding = {"candidate_id": scope, "field": field, "value": value,
                       "status": "corroborated" if direct else "inferred", "evidence_ids": ids if valid else [],
                       "basis": sorted({fact.basis for fact in supports}) if direct else [],
                       "reason": "direct literal identity-bound evidence" if direct else
                                 "proposal lacks direct identity-bound evidence or exact citations"}
            self.findings.append(finding)
            if not direct:
                self.gap("unsupported_metadata", scope, f"{field}: {finding['reason']}", ids if valid else [])
        # Contradictory retrieved literals are evidence even when the model omits one.
        conflict_ids = []
        prior_versions = {item["release"]["value"] for item in candidates
                          if item["release"]["status"] == "corroborated" and item["release"]["value"]}
        if len(direct_versions | prior_versions) > 1 or tuple_conflict:
            for fact in facts:
                if fact.field != "version":
                    continue
                for path, first, last in fact.spans:
                    read = all_reads[path]
                    if read.offsets[last] - read.offsets[first - 1] <= self.bounds.field_bytes:
                        conflict_ids.append(self.file_evidence(read, first, last))
        for item in candidates:
            self.apply(item, proposals, facts, tuple_conflict, conflict_ids)

    def _apply_deterministic_headers_only(
        self,
        scope: str,
        name: str,
        domain: str,
        root_id: str,
        candidates: list[NativeCandidate],
        header_paths: Sequence[str],
    ) -> None:
        reads: dict[str, _Read] = {}
        for path in header_paths:
            read = self.read(self.files[domain, root_id, path])
            if read is not None:
                reads[path] = read
        if not reads:
            return
        facts: list[_Fact] = []
        tuple_conflict = False
        for read in reads.values():
            parsed, conflict = _facts(read, name, self.fingerprint, self.bounds, self.gap)
            facts.extend(parsed)
            tuple_conflict |= conflict
        proposals: dict[str, list[tuple[str, bool, list[str]]]] = defaultdict(list)
        proposals["version"].extend(self.header_literals(scope, facts, reads))
        if not proposals["version"] and not tuple_conflict:
            return
        direct_versions = {fact.value for fact in facts if fact.field == "version" and fact.direct}
        prior_versions = {item["release"]["value"] for item in candidates
                          if item["release"]["status"] == "corroborated" and item["release"]["value"]}
        conflict_ids: list[str] = []
        if len(direct_versions | prior_versions) > 1 or tuple_conflict:
            for fact in facts:
                if fact.field != "version":
                    continue
                for path, first, last in fact.spans:
                    read = reads[path]
                    if read.offsets[last] - read.offsets[first - 1] <= self.bounds.field_bytes:
                        conflict_ids.append(self.file_evidence(read, first, last))
        for item in candidates:
            self.apply(item, proposals, facts, tuple_conflict, conflict_ids)

    def header_literals(self, scope: str, facts: Sequence[_Fact],
                        reads: Mapping[str, _Read]) -> list[tuple[str, bool, list[str]]]:
        """Deterministic release literals from version macros in the component's own headers.

        ``_facts`` keeps only macros whose prefix spells the component's normalized name (or a
        documented alias) and marks a literal direct only when the header is lexically complete
        with no conditional, incomplete or competing version macro. The macro span itself is the
        evidence; no model citation is involved, and the finding says so.
        """
        result: list[tuple[str, bool, list[str]]] = []
        for fact in facts:
            if fact.field != "version" or not fact.direct or fact.basis != "literal_header":
                continue
            ids: list[str] = []
            for path, first, last in fact.spans:
                read = reads[path]
                if read.offsets[last] - read.offsets[first - 1] > self.bounds.field_bytes:
                    self.gap("bounds", path, "field_bytes: header version literal span omitted")
                    break
                ids.append(self.file_evidence(read, first, last))
            else:
                ids = sorted(set(ids))
                result.append((fact.value, True, ids))
                self.findings.append({
                    "candidate_id": scope, "field": "version", "value": fact.value,
                    "status": "corroborated", "evidence_ids": ids, "basis": ["literal_header_macro"],
                    "reason": "deterministic header version macro literal under the component root; "
                              "no model citation",
                })
        return result

    def apply(self, candidate: NativeCandidate, proposals: Mapping[str, list[tuple[str, bool, list[str]]]],
              facts: Sequence[_Fact], tuple_conflict: bool, conflict_ids: list[str]) -> None:
        previous = candidate["metadata"].get("sbom_claims", {})
        claims = {}
        for field in _FIELDS:
            original = previous.get(field, _unknown())
            if field == "version":
                original = _combine(candidate["release"], original)
            elif field == "upstream":
                original = _combine(candidate["upstream"], original)
            elif field == "purl" and candidate.get("purl") and not original["value"]:
                original = {"value": candidate["purl"], "status": "inferred",
                            "evidence_ids": [], "alternatives": []}
            claims[field] = _merge(original, proposals.get(field, ()))
        versions = {fact.value for fact in facts if fact.field == "version" and fact.direct}
        if candidate["release"]["status"] == "corroborated" and candidate["release"]["value"]:
            versions.add(candidate["release"]["value"])
        if len(versions) > 1 or tuple_conflict:
            claim = claims["version"]
            claim["alternatives"] = sorted(set(claim["alternatives"]) | versions |
                                           ({claim["value"]} if claim["value"] else set()))
            claim.update(value=None, status="conflicted")
            claim["evidence_ids"] = sorted(set(claim["evidence_ids"]) | set(conflict_ids))
        purl = claims["purl"]
        if purl["status"] == "corroborated" and purl["value"]:
            parsed = _purl_parts(purl["value"])
            release = claims["version"]
            if (parsed is None or _normalized_name(parsed[1]) != _normalized_name(candidate["native_name"])
                    or (parsed[2] is not None and
                        (release["status"] == "conflicted" or
                         (release["status"] == "corroborated" and release["value"] != parsed[2])))):
                purl["alternatives"] = sorted(set(purl["alternatives"]) | {purl["value"]})
                purl.update(value=None, status="conflicted")
        for field, claim in claims.items():
            if claim["status"] == "conflicted":
                self.metrics["conflicts"] += 1
                kind = "version_conflict" if field == "version" else (
                    "repository_conflict" if field == "upstream" else "identity_conflict")
                self.gap(kind, candidate["candidate_id"], f"incompatible {field} claims retained",
                         claim["evidence_ids"])
        candidate["metadata"]["sbom_claims"] = claims
        if claims["version"]["status"] in {"corroborated", "conflicted"}:
            candidate["release"] = deepcopy(claims["version"])
            candidate["metadata"].pop("version", None)
            if candidate["release"]["status"] == "corroborated":
                candidate["metadata"]["version"] = candidate["release"]["value"]
                self.metrics["versions_corroborated"] += 1
        if claims["upstream"]["status"] in {"corroborated", "conflicted"}:
            candidate["upstream"] = deepcopy(claims["upstream"])
        direct_ids = sorted({evidence for values in proposals.values() for _, direct, ids in values
                             if direct for evidence in ids})
        if direct_ids:
            identity = candidate["identity"]
            identity_value = candidate["native_name"]
            if identity["value"] and _normalized_name(identity["value"]) == _normalized_name(identity_value):
                identity_value = identity["value"]
            if (
                identity["status"] == "conflicted"
                and identity["value"] is None
                and _normalized_name(identity_value) in {_normalized_name(alt) for alt in identity["alternatives"]}
            ):
                candidate["identity"] = {
                    "value": identity_value,
                    "status": "corroborated",
                    "evidence_ids": direct_ids,
                    "alternatives": [],
                }
            else:
                candidate["identity"] = _merge(identity, [(identity_value, True, direct_ids)])
        candidate.pop("purl", None)
        if claims["purl"]["status"] == "corroborated":
            if candidate["identity"]["status"] == "conflicted":
                purl = claims["purl"]
                purl["alternatives"] = sorted(set(purl["alternatives"]) | {purl["value"]})
                purl.update(value=None, status="conflicted")
                self.metrics["conflicts"] += 1
                self.gap("identity_conflict", candidate["candidate_id"],
                         "PURL withheld because component identity is conflicted", purl["evidence_ids"])
            else:
                candidate["purl"] = claims["purl"]["value"]
                self.metrics["purls_corroborated"] += 1
        release = candidate["release"]
        if ("purl" not in candidate and claims["purl"]["status"] == "unknown"
                and not any(fact.field == "purl" for fact in facts)
                and release["status"] == "corroborated" and release["value"]
                and candidate["identity"]["status"] == "corroborated"):
            # No package-manager coordinate exists anywhere: derive the generic locator from the
            # corroborated name and release so advisories can be matched. Nothing else is derived.
            generic = _generic_purl(candidate["native_name"], release["value"])
            if generic is not None:
                claims["purl"] = {"value": generic, "status": "inferred",
                                  "evidence_ids": list(release["evidence_ids"]), "alternatives": []}
                candidate["purl"] = generic
                self.findings.append({
                    "candidate_id": candidate["candidate_id"], "field": "purl", "value": generic,
                    "status": "inferred", "evidence_ids": list(release["evidence_ids"]),
                    "basis": ["derived_generic_purl"],
                    "reason": "generic PURL derived from the corroborated component name and release; "
                              "not an observed package-manager coordinate",
                })
        candidate["evidence_ids"] = sorted(set(candidate["evidence_ids"]) |
                                           {key for claim in claims.values() for key in claim["evidence_ids"]})

    def _expand_multi_component_group(
        self, domain: str, root_id: str, root: str, group: list[NativeCandidate],
    ) -> tuple[list[tuple[list[NativeCandidate], set[str] | None]], bool, bool]:
        by_name: dict[str, list[NativeCandidate]] = defaultdict(list)
        for item in group:
            by_name[_normalized_name(item["native_name"])].append(item)
        peer_names = sorted(by_name)
        peer_set = set(peer_names)
        is_marked_ambiguous = (
            any(c["identity"]["status"] == "conflicted" for c in group)
            or any(
                g["kind"] == "ambiguous_root"
                and g["scope"] in {root, *(c["candidate_id"] for c in group)}
                for g in self.discovery["gaps"]
            )
        )
        has_explicit_nonconservative_overlap = any(
            isinstance(c.get("metadata", {}).get("curation"), Mapping)
            and c["metadata"]["curation"].get("conservative") is False
            and not c["metadata"]["curation"].get("disambiguated", False)
            for c in group
        )
        if has_explicit_nonconservative_overlap and not is_marked_ambiguous:
            return [(group, None)], False, False

        if not root.startswith("@command/") and not has_explicit_nonconservative_overlap:
            reverse_aliases = {target: prefix for prefix, target in _MACRO_PREFIX_ALIASES.items()}
            local_paths = sorted(
                path for (f_dom, f_rid, path) in self.files
                if f_dom == domain and f_rid == root_id and _within(path, root)
            )
            root_leaf = PurePosixPath(root).name if root != "." else ""
            root_owners = [cname for cname in peer_names if root_leaf and _named_path(cname, [root_leaf])]
            enclosing_owner = root_owners[0] if len(root_owners) == 1 else None
            partitioned: dict[str, set[str]] = {cname: set() for cname in peer_names}
            direct_ev_paths: dict[str, set[str]] = {cname: set() for cname in peer_names}
            shared_paths: set[str] = set()
            aborted = False
            for path in local_paths:
                ev_owners: set[str] = set()
                for cname, members in by_name.items():
                    for src in members:
                        for claim_field in ("release", "upstream"):
                            for eid in src[claim_field]["evidence_ids"]:
                                if eid in self.evidence and self.evidence[eid]["path"] == path:
                                    ev_owners.add(cname)
                for ev in self.evidence.values():
                    if ev["domain"] == domain and ev["root_id"] == root_id and ev["path"] == path:
                        ev_owners.update(_evidence_peer_owners(ev, peer_set, reverse_aliases))
                if len(ev_owners) > 1:
                    shared_paths.add(path)
                    continue
                if len(ev_owners) == 1:
                    owner = next(iter(ev_owners))
                    partitioned[owner].add(path)
                    direct_ev_paths[owner].add(path)
                    continue
                rel_path = (
                    path[len(root) + 1:]
                    if root != "." and path.startswith(root + "/")
                    else (PurePosixPath(path).name if path == root else path)
                )
                exact_matches = [
                    cname for cname in peer_names
                    if _named_path(cname, [rel_path])
                    or (cname in reverse_aliases and _named_path(reverse_aliases[cname], [rel_path]))
                ]
                if len(exact_matches) > 1:
                    aborted = True
                    break
                if len(exact_matches) == 1:
                    partitioned[exact_matches[0]].add(path)
                    continue
                rel_stems = [
                    re.sub(r"[^a-z0-9]", "", PurePosixPath(part).stem.casefold())
                    for part in rel_path.split("/")
                    if part.casefold() not in _CURATION_GENERIC
                ]
                prefix_scores: list[tuple[int, str]] = []
                for cname in peer_names:
                    tokens = [re.sub(r"[^a-z0-9]", "", cname.casefold())]
                    if cname in reverse_aliases:
                        tokens.append(re.sub(r"[^a-z0-9]", "", reverse_aliases[cname].casefold()))
                    best = max(
                        (
                            len(tok)
                            for tok in tokens
                            if len(tok) >= 2 and any(stem.startswith(tok) for stem in rel_stems)
                        ),
                        default=0,
                    )
                    if best > 0:
                        prefix_scores.append((best, cname))
                if prefix_scores:
                    top_len = max(score for score, _ in prefix_scores)
                    top_owners = [cname for score, cname in prefix_scores if score == top_len]
                    if len(top_owners) > 1:
                        aborted = True
                        break
                    partitioned[top_owners[0]].add(path)
                    continue
                if enclosing_owner is not None and PurePosixPath(path).suffix.casefold() not in _HEADERS:
                    partitioned[enclosing_owner].add(path)

            if (
                not aborted
                and all(bool(partitioned[cname]) for cname in peer_names)
                and sum(len(v) for v in partitioned.values()) == len(set().union(*partitioned.values()))
                and all(
                    any(
                        _is_specific_code_or_metadata_file(
                            p, root, cname, reverse_aliases, direct_ev_paths[cname]
                        )
                        for p in partitioned[cname]
                    )
                    for cname in peer_names
                )
            ):
                splits: list[tuple[list[NativeCandidate], set[str] | None]] = []
                for cname in peer_names:
                    scoped_set = set(partitioned[cname])
                    members = by_name[cname]
                    for cand in members:
                        for claim_field in ("release", "upstream"):
                            kept = [
                                eid for eid in cand[claim_field]["evidence_ids"]
                                if eid in self.evidence
                                and self.evidence[eid]["path"] not in shared_paths
                                and (
                                    self.evidence[eid]["path"] in scoped_set
                                    or self.evidence[eid]["domain"] == "run"
                                )
                            ]
                            if cand[claim_field]["evidence_ids"] and not kept:
                                cand[claim_field] = _unknown()
                                if claim_field == "release":
                                    cand["metadata"].pop("version", None)
                                else:
                                    cand["metadata"].pop("repository_url", None)
                                    cand["repository"] = None
                            elif kept != cand[claim_field]["evidence_ids"]:
                                cand[claim_field]["evidence_ids"] = kept
                        scoped_eids = sorted(
                            eid for eid in cand["evidence_ids"]
                            if eid in self.evidence
                            and self.evidence[eid]["path"] not in shared_paths
                            and (
                                self.evidence[eid]["path"] in scoped_set
                                or self.evidence[eid]["path"] == root
                                or self.evidence[eid]["domain"] == "run"
                            )
                        )
                        if scoped_eids:
                            cand["evidence_ids"] = scoped_eids
                            cand["observations"] = _unique_records([
                                row for row in cand["observations"]
                                if "evidence_id" not in row or row["evidence_id"] in set(scoped_eids)
                            ])
                        if (
                            cand["identity"]["status"] == "conflicted"
                            and cand["identity"]["value"] is None
                            and cname in {_normalized_name(alt) for alt in cand["identity"]["alternatives"]}
                        ):
                            id_eids = (
                                [eid for eid in cand["identity"]["evidence_ids"] if eid in set(cand["evidence_ids"])]
                                or list(cand["evidence_ids"])
                            )
                            cand["identity"] = {
                                "value": cname,
                                "status": "inferred",
                                "evidence_ids": sorted(set(id_eids)),
                                "alternatives": [],
                            }
                    splits.append((members, scoped_set))
                return splits, True, False

        if is_marked_ambiguous:
            return [(by_name[cname], None) for cname in peer_names], False, True
        return [(group, None)], False, False

    def run(self) -> InvestigationResult:
        candidates = self.discovery["candidates"]
        self.metrics["input_candidates"] = len(candidates)
        fingerprints = {item["source_fingerprint"] for item in self.evidence.values()}
        if len(fingerprints) > 1:
            raise NativeInputIntegrityError("discovery contains multiple source fingerprints")
        self.fingerprint = next(iter(fingerprints), "")
        groups: dict[tuple[str, str, str], list[NativeCandidate]] = defaultdict(list)
        for candidate in sorted(candidates, key=lambda item: item["candidate_id"]):
            _relative(candidate["package_root"], dot=True)
            if any(not _literal(candidate[key], self.bounds.field_bytes) for key in (
                    "candidate_id", "native_name", "root_id", "package_root")):
                self.gap("bounds", candidate["candidate_id"], "field_bytes: candidate omitted")
                self.metrics["omitted_candidates"] += 1
                continue
            if not self.fingerprint:
                self.gap("input_missing", candidate["candidate_id"], "discovery lacks source fingerprint evidence")
                continue
            domain = self.domain(candidate)
            if domain is not None:
                self.domains[id(candidate)] = domain
                groups[domain, candidate["root_id"], candidate["package_root"]].append(candidate)
        disambiguated_roots: set[str] = set()
        shared_ambiguous_groups: list[tuple[str, list[NativeCandidate]]] = []
        work_items: list[tuple[str, list[NativeCandidate], set[str] | None]] = []
        for (domain, root_id, root), group in sorted(groups.items()):
            curated_splits = _split_curated_group(group)
            if len(curated_splits) > 1 or len({_normalized_name(c["native_name"]) for c in group}) <= 1:
                work_items.extend((domain, sub_group, allowed_paths) for sub_group, allowed_paths in curated_splits)
                continue
            expanded, cleared_root, shared_ambiguous = self._expand_multi_component_group(
                domain, root_id, root, group
            )
            if cleared_root:
                disambiguated_roots.add(root)
            if shared_ambiguous:
                shared_ambiguous_groups.append((root, group))
            work_items.extend((domain, sub_group, allowed_paths) for sub_group, allowed_paths in expanded)
        active_items = work_items[:self.bounds.component_limit]
        overflow_items = work_items[self.bounds.component_limit:]
        if self.propose is None or self.max_workers == 1 or len(active_items) <= 1:
            for domain, group, allowed_paths in active_items:
                self.root(group, domain, allowed_paths=allowed_paths)
        else:
            bundles = _prepare_investigation_proposer_bundles(self.propose)
            other_roots_by_index: list[set[str]] = []
            for domain, group, _allowed_paths in active_items:
                group_ids = {id(c) for c in group}
                root_id = group[0]["root_id"]
                other_roots_by_index.append({
                    item["package_root"]
                    for item in self.discovery["candidates"]
                    if item["root_id"] == root_id
                    and id(item) not in group_ids
                    and self.domains.get(id(item)) == domain
                })

            def _run_root_batch(item_idx: int) -> _RootInvestigationOutcome:
                domain, group, allowed_paths = active_items[item_idx]
                batch_propose, child_proposer = _fork_investigation_proposer(self.propose, bundles)
                worker = self._fork_root_worker(batch_propose)
                local_candidates = deepcopy(group)
                try:
                    worker.root(
                        local_candidates,
                        domain,
                        allowed_paths=allowed_paths,
                        other_roots=other_roots_by_index[item_idx],
                    )
                except BaseException as exc:
                    return _RootInvestigationOutcome(
                        candidates=local_candidates,
                        metrics=worker.metrics,
                        new_evidence=worker._new_evidence,
                        gaps=worker.gaps,
                        findings=worker.findings,
                        child_proposer=child_proposer,
                        fatal_error=exc,
                    )
                return _RootInvestigationOutcome(
                    candidates=local_candidates,
                    metrics=worker.metrics,
                    new_evidence=worker._new_evidence,
                    gaps=worker.gaps,
                    findings=worker.findings,
                    child_proposer=child_proposer,
                )

            worker_count = min(self.max_workers, len(active_items))
            outcomes: list[_RootInvestigationOutcome] = []
            with PublicationThreadPoolExecutor(
                max_workers=worker_count, thread_name_prefix="dep-investigate"
            ) as pool:
                futures = [pool.submit(_run_root_batch, idx) for idx in range(len(active_items))]
                outcomes = [fut.result() for fut in futures]

            for (_domain, group, _allowed_paths), outcome in zip(active_items, outcomes, strict=True):
                _merge_investigation_proposer(self.propose, outcome.child_proposer)
                if outcome.fatal_error is not None:
                    raise outcome.fatal_error
                for dst, src in zip(group, outcome.candidates, strict=True):
                    dst.clear()
                    dst.update(src)
                for key, value in outcome.metrics.items():
                    self.metrics[key] += value
                self.evidence.update(outcome.new_evidence)
                self.gaps.update(outcome.gaps)
                self.findings.extend(outcome.findings)

        for _domain, group, _allowed_paths in overflow_items:
            self.metrics["omitted_candidates"] += len(group)
            self.gap("bounds", group[0]["candidate_id"], "component_limit: investigation omitted")
        for root, group in shared_ambiguous_groups:
            if all(c["identity"]["status"] == "corroborated" for c in group):
                disambiguated_roots.add(root)
            else:
                self.gap(
                    "ambiguous_root",
                    group[0]["candidate_id"],
                    "multiple named components share one physical package root",
                )
        if disambiguated_roots:
            self.discovery["gaps"] = [
                item for item in self.discovery["gaps"]
                if not (
                    item["scope"] in disambiguated_roots
                    and (item["kind"], item["detail"]) in {
                        ("identity_conflict", "multiple package names at one locality"),
                        ("identity_conflict", "incompatible literal claims retained"),
                        ("ambiguous_root", "multiple package identities share a locality"),
                    }
                )
            ]
        for candidate in candidates:
            purl = candidate.get("purl")
            if purl is None:
                continue
            claims = candidate["metadata"].setdefault("sbom_claims", {})
            observed = claims.get("purl", _unknown())
            parsed = _purl_parts(purl) if isinstance(purl, str) else None
            release = candidate["release"]
            eligible = (
                observed["status"] == "corroborated" and observed["value"] == purl
                and bool(observed["evidence_ids"])
                and set(observed["evidence_ids"]) <= self.evidence.keys()
                and candidate["identity"]["status"] == "corroborated"
                and parsed is not None
                and _normalized_name(parsed[1]) == _normalized_name(candidate["native_name"])
                and (parsed[2] is None or (
                    release["status"] != "conflicted" and
                    (release["status"] != "corroborated" or release["value"] == parsed[2])))
            )
            derived = (
                observed["status"] == "inferred" and observed["value"] == purl
                and bool(observed["evidence_ids"])
                and set(observed["evidence_ids"]) <= self.evidence.keys()
                and candidate["identity"]["status"] == "corroborated"
                and release["status"] == "corroborated" and bool(release["value"])
                and purl == _generic_purl(candidate["native_name"], release["value"])
            )
            if not eligible and not derived:
                claims["purl"] = _merge(observed, [(purl, False, [])])
                if claims["purl"]["status"] == "corroborated":
                    claims["purl"]["status"] = "inferred"
                candidate.pop("purl")
                self.gap("unsupported_metadata", candidate["candidate_id"],
                         "unsubstantiated or inconsistent existing PURL retained only as a claim")
        self.discovery["evidence"] = [self.evidence[key] for key in sorted(self.evidence)]
        gaps = [self.gaps[key] for key in sorted(self.gaps)]
        self.discovery["gaps"] = list({canonical_json(item): item for item in [
            *self.discovery["gaps"], *gaps,
        ]}.values())
        for field, prefix in (("identity", "identities_"), ("release", "releases_")):
            for status in ("unknown", "inferred", "corroborated", "conflicted"):
                key = prefix + status
                if key in self.discovery["metrics"]:
                    count = sum(item[field]["status"] == status for item in candidates)
                    self.discovery["metrics"][key] = count
                    if key in self.discovery["coverage"]:
                        self.discovery["coverage"][key] = count
        return {"schema": INVESTIGATION_SCHEMA, "discovery": self.discovery,
                "findings": self.findings, "gaps": gaps, "metrics": self.metrics}


def investigate_native_metadata(
    discovery: DiscoveryResult, files: Sequence[NativeFile], *,
    read_file: Callable[[NativeFile, int], bytes], propose: Propose | None,
    bounds: NativeInferenceBounds, max_workers: int = DEFAULT_INVESTIGATION_WORKERS,
) -> InvestigationResult:
    """Investigate each physical root once; callback retries and usage belong to transport.

    Catalog paths and target contents are data. Plans can select only exact, bounded catalog
    entries. Inferred proposals remain in ``metadata.sbom_claims`` and findings, never as an
    SPDX-eligible PURL or a promoted release. Two deterministic sources need no model citation:
    a version macro the parser reads from a header under the component's own root corroborates
    the release (basis ``literal_header_macro``), and a candidate with a corroborated name and
    release but no package-manager coordinate of any kind publishes
    ``pkg:generic/<name>@<release>`` as an inferred, evidence-bound PURL
    (basis ``derived_generic_purl``). Reader custody/integrity errors propagate.
    Independent roots execute across ``PublicationThreadPoolExecutor(max_workers=max_workers)``
    and reassemble in canonical ``0..N-1`` root order on the main thread.
    """
    if not isinstance(bounds, NativeInferenceBounds) or not callable(read_file):
        raise ValueError("NativeInferenceBounds and read_file are required")
    if type(max_workers) is not int or max_workers < 1:
        raise ValueError("max_workers must be a positive integer")
    if not isinstance(files, Sequence) or isinstance(files, (str, bytes)):
        raise ValueError("native files must be a finite sequence")
    return _Investigation(
        discovery, files, read_file=read_file, propose=propose, bounds=bounds, max_workers=max_workers
    ).run()


__all__ = ["DEFAULT_INVESTIGATION_WORKERS", "investigate_native_metadata"]
