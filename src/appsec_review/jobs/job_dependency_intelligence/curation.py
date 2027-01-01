"""Pure, bounded component proposals over authenticated native discovery context."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Mapping, Sequence
from copy import deepcopy
from dataclasses import dataclass
from pathlib import PurePosixPath
import re
import threading
from typing import Any, Literal

from appsec_review.storage import canonical_json
from appsec_review.storage.shared import PublicationThreadPoolExecutor

from .discovery import (
    _DEFINE, _HEADERS, _MACRO_PREFIX_ALIASES, _domain, _header_lines,
    _macro_subject, _physical_lines, _reference, _relative, _text, _within,
)
from .native_inference_contracts import (
    CURATION_SCHEMA, CurationResult, CuratedComponent, NativeInferenceBounds,
    NativeInferenceError, NativeInferenceOverCap, Propose, SdkGroup, inference_identity,
)
from .native_sbom_contracts import (
    DISCOVERY_SCHEMA, Claim, CoverageGap, DiscoveryResult, NativeCandidate, NativeEvidence,
    NativeFile, NativeInputIntegrityError, evidence_identity,
)


_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.+\-]{0,255}")
_GENERIC = frozenset({
    "include", "includes", "header", "headers", "lib", "libs", "library", "libraries",
    "vendor", "vendors", "third-party", "third_party", "external", "deps", "dependencies",
    "src", "source", "sdk", ".", "",
})
_RULES = (
    "Return the curation schema with integer input_records equal to this batch size. "
    "Candidate references are INPUT IDs. Account for every input as selected, rejected or "
    "uncertain; multiple named libraries may share a noisy input. Keep independently named "
    "components, even inside SDK families. Prefix/namespace similarity alone is not a package "
    "boundary: SDK groups require coherent packaging/header-path context as well. Unfamiliar "
    "framework names are allowed when exact paths support them. Use only supplied context_paths: "
    "a candidate's context_paths are exactly the supporting_paths a library citing it may use. "
    "Same-named inputs (one dependency seen from several commands or units) are one library "
    "entry listing every candidate_id with the union of their context_paths; a name appears once. "
    "Libraries and groups are sorted by name; all reference/path/name lists are sorted and unique. "
    "Each SDK group's candidate_ids and supporting_paths equal its member libraries' unions. "
    "Kinds are library or sdk-component. Do not supply statuses or confidence."
)


# Output budget of one curation reply, in tokens, estimated from CURATION_SCHEMA: the envelope
# (schema, input_records, four list keys) and, per candidate, one library entry (name, kind, a
# 48-character candidate id, one supporting path, a one-sentence basis) or an uncertain/rejected id.
# Thinking tokens, which the providers report inside output_tokens, are not estimable here and are
# the reason max_output_tokens must leave room beyond this structured size.
ENVELOPE_TOKENS = 256
DECISION_TOKENS = 128


def curation_batch_size(bounds: NativeInferenceBounds, max_output_tokens: int | None) -> int:
    """Candidates per curation call: the configured batch bound, lowered so one reply fits the output cap."""
    if max_output_tokens is None:
        return bounds.batch_candidates
    if type(max_output_tokens) is not int or max_output_tokens < 1:
        raise ValueError("max_output_tokens must be a positive integer")
    return max(1, min(bounds.batch_candidates, (max_output_tokens - ENVELOPE_TOKENS) // DECISION_TOKENS))


class _InvalidProposal(ValueError):
    pass


def _unique(values: Sequence[Any]) -> list[Any]:
    records = {canonical_json(value): value for value in values}
    return [records[key] for key in sorted(records)]


def _unknown() -> Claim:
    return {"value": None, "status": "unknown", "evidence_ids": [], "alternatives": []}


def _oversized_field(value: Any, bound: int) -> bool:
    if isinstance(value, str):
        return len(value.encode()) > bound
    if isinstance(value, Mapping):
        return any(_oversized_field(key, bound) or _oversized_field(item, bound)
                   for key, item in value.items())
    if isinstance(value, (list, tuple)):
        return any(_oversized_field(item, bound) for item in value)
    return False


def _normalized(value: str) -> str:
    return value.casefold().replace("_", "-")


def _listed(label: str, values: Sequence[str], limit: int = 5) -> str:
    """Name the first offending values in a rejection so an audit sees them without a replay."""
    if not values:
        return ""
    shown = ", ".join(values[:limit])
    more = f" (+{len(values) - limit} more)" if len(values) > limit else ""
    return f"{label}: {shown}{more}"


_PATH_ONLY_EVIDENCE_KINDS = frozenset({
    "vendored_path", "header_path", "source_inventory_entry",
    "unsupported_metadata", "catalog_path", "license_observation",
})


def _evidence_peer_owners(
    ev: Mapping[str, Any], peer_set: set[str], reverse_aliases: Mapping[str, str],
) -> set[str]:
    """Return normalized component names in ``peer_set`` directly named by ``ev`` (ignoring C comments)."""
    kind = str(ev.get("kind") or "")
    if kind in _PATH_ONLY_EVIDENCE_KINDS:
        return set()
    raw_val = str(ev.get("value") or "")
    if kind in {"macro_version", "macro_version_tuple"}:
        phys = [(line, (0, len(line), idx, idx)) for idx, line in enumerate(_physical_lines(raw_val), 1)]
        masked, _ = _header_lines(phys) if phys else ([], False)
        owners: set[str] = set()
        for parsed, _, _ in masked:
            m_def = _DEFINE.match(parsed)
            if not m_def:
                continue
            subj = _macro_subject(m_def.group(1))
            if subj is not None:
                norm_s = _normalized(subj)
                if norm_s in peer_set:
                    owners.add(norm_s)
        return owners
    ev_tokens = {tok.casefold() for tok in re.findall(r"[A-Za-z0-9]+", raw_val)}
    matched: set[str] = set()
    for cname in peer_set:
        ctokens = {cname} | ({reverse_aliases[cname]} if cname in reverse_aliases else set())
        if ctokens & ev_tokens:
            matched.add(cname)
    return matched


def _is_specific_code_or_metadata_file(
    path: str, root: str, cname: str, reverse_aliases: Mapping[str, str],
    direct_ev_paths: set[str],
) -> bool:
    pure = PurePosixPath(path)
    lower_name = pure.name.casefold()
    suffix = pure.suffix.casefold()
    rel_path = (
        path[len(root) + 1:]
        if root != "." and path.startswith(root + "/")
        else (pure.name if path == root else path)
    )
    if _named_path(cname, [rel_path]) or (
        cname in reverse_aliases and _named_path(reverse_aliases[cname], [rel_path])
    ):
        return True
    if path in direct_ev_paths and (
        suffix in _HEADERS or lower_name.endswith((".pc", "config.cmake", "-config.cmake"))
    ):
        return True
    return False


def _named_path(name: str, paths: Sequence[str]) -> bool:
    compact = re.sub(r"[^a-z0-9]", "", name.casefold())
    return bool(compact) and any(
        compact == re.sub(r"[^a-z0-9]", "", PurePosixPath(part).stem.casefold())
        for path in paths for part in path.split("/") if part.casefold() not in _GENERIC
    )


def _strings(value: object, label: str, bounds: NativeInferenceBounds, *,
             nonempty: bool = False) -> list[str]:
    if not isinstance(value, list) or (nonempty and not value):
        raise _InvalidProposal(f"{label} must be a {'nonempty ' if nonempty else ''}list")
    if any(not isinstance(item, str) or not item or any(ord(char) < 32 for char in item)
           or len(item.encode()) > bounds.field_bytes for item in value):
        raise _InvalidProposal(f"{label} contains an invalid or oversized string")
    if value != sorted(set(value)):
        raise _InvalidProposal(f"{label} must be sorted and unique")
    return value


def _name(value: object, bounds: NativeInferenceBounds) -> str:
    if (not isinstance(value, str) or not _NAME.fullmatch(value)
            or len(value.encode()) > bounds.field_bytes):
        raise _InvalidProposal("invalid or oversized component/group name")
    return value


def _basis(value: object, bounds: NativeInferenceBounds) -> str:
    if (not isinstance(value, str) or not value.strip() or value != value.strip()
            or any(ord(char) < 32 for char in value) or len(value.encode()) > bounds.field_bytes):
        raise _InvalidProposal("invalid or oversized proposal basis")
    return value


def _merge_claim(claims: Sequence[Claim]) -> Claim:
    if all(claim == claims[0] for claim in claims):
        return deepcopy(claims[0])
    known = [claim for claim in claims if claim["status"] != "unknown"]
    if not known:
        return _unknown()
    values = sorted({value for claim in known
                     for value in [claim["value"], *claim["alternatives"]] if value is not None})
    refs = sorted({ref for claim in known for ref in claim["evidence_ids"]})
    conflicted = len(values) > 1 or any(claim["status"] == "conflicted" for claim in known)
    if conflicted:
        return {"value": None, "status": "conflicted", "evidence_ids": refs,
                "alternatives": values}
    return {"value": values[0] if values else None,
            "status": "corroborated" if any(claim["status"] == "corroborated" for claim in known)
            else "inferred", "evidence_ids": refs, "alternatives": []}


def _evidence_matches_file(record: Mapping[str, Any], file: Mapping[str, Any]) -> bool:
    """Whether an evidence record describes the accepted catalog file it names.

    ``sha256`` and ``upstream`` must agree exactly. ``backing`` may legitimately differ in one way:
    the accepted catalog publishes workspace records before their bytes are read, so their
    ``backing`` is null, and the discovery reader fills an exact-byte backing on the record it reads
    (``integration.read_native_file``), which the evidence then carries. Such a filled backing is
    accepted only when its identity is the file's own ``sha256`` and ``size_bytes``.
    """
    if record["sha256"] != file["sha256"] or record["upstream"] != file["upstream"]:
        return False
    if record["backing"] == file["backing"]:
        return True
    filled = record.get("backing")
    return (file.get("backing") is None and isinstance(filled, Mapping)
            and (filled.get("sha256"), filled.get("size_bytes")) == (file["sha256"], file["size_bytes"]))


class _Curation:
    def __init__(self, discovery: DiscoveryResult, files: Sequence[NativeFile],
                 bounds: NativeInferenceBounds) -> None:
        self.bounds = bounds
        self.discovery = deepcopy(discovery)
        self.files: dict[tuple[str, str, str], NativeFile] = {}
        self.evidence: dict[str, NativeEvidence] = {}
        self.sources: dict[str, NativeCandidate] = {}
        self.domains: dict[str, str] = {}
        self.context: dict[str, dict[str, Any]] = {}
        self.effective: dict[str, NativeCandidate] = {}
        self.components: dict[str, CuratedComponent] = {}
        self.inferred_components: set[str] = set()
        self.groups: dict[str, SdkGroup] = {}
        self.decisions: list[dict[str, Any]] = []
        self.gaps: list[CoverageGap] = []
        self.uncertain: set[str] = set()
        self.excluded: set[str] = set()
        self.omitted: set[str] = set()
        self.omitted_files: set[tuple[str, str, str]] = set()
        self.calls = 0
        self._validate_inputs(files)

    def _validate_inputs(self, files: Sequence[NativeFile]) -> None:
        if self.discovery["schema"] != DISCOVERY_SCHEMA:
            raise NativeInputIntegrityError("Unsupported native discovery schema")
        if not isinstance(files, Sequence) or isinstance(files, (str, bytes)):
            raise ValueError("native files must be a finite sequence")
        for file in files:
            _domain(file)
            if "domain" not in file or "backing" not in file:
                raise ValueError("native file requires domain and backing")
            _text(file.get("root_id"), "root_id")
            _reference(file)
            _reference(file.get("upstream"))
            if file["backing"] is not None:
                backing = _reference(file["backing"])
                if (backing["sha256"], backing["size_bytes"]) != (
                        file["sha256"], file["size_bytes"]):
                    raise NativeInputIntegrityError("native backing identity differs from accepted file")
            key = file["domain"], file["root_id"], file["path"]
            if key in self.files and self.files[key] != file:
                raise NativeInputIntegrityError("conflicting accepted native file records")
            self.files[key] = deepcopy(file)
        fingerprints = set()
        for record in self.discovery["evidence"]:
            identifier = record["evidence_id"]
            if evidence_identity(record) != identifier or not record["selector"]:
                raise NativeInputIntegrityError("Unbound or changed native evidence")
            if identifier in self.evidence and self.evidence[identifier] != record:
                raise NativeInputIntegrityError("Conflicting native evidence ID")
            key = record["domain"], record["root_id"], record["path"]
            if key in self.files and not _evidence_matches_file(record, self.files[key]):
                raise NativeInputIntegrityError("native evidence differs from accepted catalog")
            self.evidence[identifier] = record
            fingerprints.add(record["source_fingerprint"])
        if "source_fingerprint" in self.discovery:
            fingerprints.add(self.discovery["source_fingerprint"])
        if len(fingerprints) > 1:
            raise NativeInputIntegrityError("native discovery mixes source fingerprints")
        self.fingerprint = next(iter(fingerprints), "")
        for candidate in self.discovery["candidates"]:
            identifier = candidate["candidate_id"]
            _text(identifier, "candidate_id")
            _text(candidate["native_name"], "native_name")
            _relative(candidate["package_root"], dot=True)
            _text(candidate["root_id"], "root_id")
            if identifier in self.sources and self.sources[identifier] != candidate:
                raise NativeInputIntegrityError("Conflicting native candidate ID")
            refs = set(candidate["evidence_ids"])
            for field in ("identity", "release", "upstream"):
                claim = candidate[field]
                if claim["status"] not in {"unknown", "inferred", "corroborated", "conflicted"}:
                    raise NativeInputIntegrityError("Unknown native claim status")
                if claim["status"] == "corroborated" and (
                        not claim["value"] or not claim["evidence_ids"]):
                    raise NativeInputIntegrityError("Unsupported corroborated native claim")
                refs.update(claim["evidence_ids"])
            refs.update(row["evidence_id"] for row in candidate["observations"]
                        if "evidence_id" in row)
            if not refs <= self.evidence.keys():
                raise NativeInputIntegrityError("Unknown native evidence reference")
            if not self.fingerprint:
                raise NativeInputIntegrityError("Native candidate lacks source identity")
            domains = {self.evidence[ref]["domain"] for ref in refs
                       if self.evidence[ref]["domain"] in {"target", "workspace"}
                       and self.evidence[ref]["root_id"] == candidate["root_id"]}
            prior_curation = candidate["metadata"].get("curation")
            explicit = prior_curation.get("domain") if isinstance(prior_curation, Mapping) else None
            if explicit is not None:
                domains.add(explicit)
            if len(domains) > 1 or (domains and not domains <= {"target", "workspace"}):
                raise NativeInputIntegrityError("Native candidate has ambiguous source domain")
            self.domains[identifier] = next(iter(domains), _domain(candidate))
            self.sources[identifier] = candidate
        for gap in self.discovery["gaps"]:
            if not set(gap["evidence_ids"]) <= self.evidence.keys():
                raise NativeInputIntegrityError("Unknown native gap evidence reference")

    def gap(self, identifier: str, detail: str, *, bound: bool = False) -> None:
        refs = self.sources[identifier]["evidence_ids"] if identifier in self.sources else []
        self.gaps.append({
            "kind": "bounds" if bound else "unsupported_metadata",
            "scope": identifier, "detail": detail.encode()[:self.bounds.field_bytes].decode(
                "utf-8", errors="ignore"), "evidence_ids": sorted(set(refs)),
        })

    def locality(self, identifier: str) -> tuple[str, str, str]:
        source = self.sources[identifier]
        return self.domains[identifier], source["root_id"], source["package_root"]

    def make_context(self, identifier: str) -> dict[str, Any]:
        source = self.sources[identifier]
        domain, root_id, root = self.locality(identifier)
        refs = set(source["evidence_ids"])
        for field in ("identity", "release", "upstream"):
            refs.update(source[field]["evidence_ids"])
        refs.update(row["evidence_id"] for row in source["observations"] if "evidence_id" in row)
        evidence = [self.evidence[ref] for ref in sorted(refs)]
        # The candidate's own evidence resolves it, so every record it cites inside its build root
        # is accepted context: catalog files of its domain and run-owned command or artifact
        # records (domain "run") alike. Keying by the candidate's domain dropped the run records,
        # left link-command candidates with empty context_paths and rejected replies that cited
        # the very paths the request showed (run 2026-11-17-0004, D-dependency_intelligence-5).
        evidence_paths = {row["path"] for row in evidence if row["root_id"] == root_id}
        catalog = [file for key, file in sorted(self.files.items())
                   if key[:2] == (domain, root_id) and _within(file["path"], root)]
        catalog.sort(key=lambda file: (file["path"] not in evidence_paths,
                                      PurePosixPath(file["path"]).suffix.casefold()
                                      not in {".h", ".hh", ".hpp", ".hxx", ".inc"},
                                      file["path"]))
        omitted = catalog[self.bounds.files_per_root:]
        if omitted:
            self.omitted_files.update((file["domain"], file["root_id"], file["path"])
                                      for file in omitted)
            self.gap(identifier, f"curation files_per_root: omitted {len(omitted)} catalog paths",
                     bound=True)
        catalog = sorted(catalog[:self.bounds.files_per_root], key=lambda file: file["path"])
        context = {
            **deepcopy(source), "domain": domain, "evidence": deepcopy(evidence),
            "files": deepcopy(catalog),
            "context_paths": sorted(evidence_paths | {file["path"] for file in catalog}),
        }
        self.context[identifier] = context
        return context

    def payload(self, identifiers: list[str]) -> dict[str, Any]:
        fields = ("candidate_id", "native_name", "package_root", "root_id", "domain", "context_paths")
        return {"schema": CURATION_SCHEMA, "input_records": len(identifiers),
                "candidates": [{key: deepcopy(self.context[identifier][key]) for key in fields}
                               for identifier in identifiers],
                "rules": _RULES}

    def preserve(self, identifier: str, reason: str, *, bound: bool = False) -> None:
        reason = reason.encode()[:self.bounds.field_bytes].decode("utf-8", errors="ignore")
        self.uncertain.add(identifier)
        if bound:
            self.omitted.add(identifier)
        self.gap(identifier, "curation: " + reason, bound=bound)
        basis = ("Conservative original: " + reason).encode()[:self.bounds.field_bytes].decode(
            "utf-8", errors="ignore")
        self.add_component(self.sources[identifier]["native_name"], "library", [identifier], [],
                           basis, conservative=True)
        self.decisions.append({"candidate_id": identifier, "decision": "uncertain",
                               "reason": reason})

    def _path_evidence(self, identifier: str, path: str) -> list[str]:
        domain, root_id, _ = self.locality(identifier)
        context = self.context[identifier]
        matched = [row["evidence_id"] for row in context["evidence"]
                   if (row["root_id"], row["path"]) == (root_id, path)]
        if matched:
            return matched
        file = self.files[domain, root_id, path]
        record: NativeEvidence = {
            "evidence_id": "", "kind": "catalog_path", "value": path,
            "source_fingerprint": self.fingerprint, "domain": domain, "root_id": root_id,
            "path": path, "sha256": file["sha256"], "upstream": deepcopy(file["upstream"]),
            "backing": deepcopy(file["backing"]), "selector": {"catalog_path": path},
        }
        record["evidence_id"] = evidence_identity(record)
        self.evidence[record["evidence_id"]] = record
        return [record["evidence_id"]]

    def add_component(self, name: str, kind: Literal["library", "sdk-component"],
                      identifiers: list[str], paths: list[str],
                      basis: str, *, conservative: bool = False) -> None:
        name = _normalized(name)
        component_id = inference_identity("component", {"name": name})
        if component_id not in self.components:
            self.components[component_id] = {
                "component_id": component_id, "name": name, "kind": kind,
                "candidate_ids": [], "source_candidate_ids": [], "supporting_paths": [],
                "basis": basis,
            }
        component = self.components[component_id]
        if kind == "sdk-component":
            component["kind"] = "sdk-component"
        component["basis"] = min(component["basis"], basis)
        grouped: dict[tuple[str, str, str], list[str]] = defaultdict(list)
        for identifier in identifiers:
            grouped[self.locality(identifier)].append(identifier)
        if not conservative and paths:
            for key in list(grouped):
                if key not in grouped:
                    continue
                domain, root_id, parent_root = key
                if parent_root.startswith("@command/"):
                    continue
                children = [
                    other for other in grouped
                    if other != key and other[:2] == (domain, root_id)
                    and not other[2].startswith("@command/")
                    and _within(other[2], parent_root)
                ]
                if not children:
                    continue
                parent_paths = {
                    path for path in paths
                    for source in grouped[key]
                    if path in self.context[source]["context_paths"]
                }
                parent_same_claims = any(
                    _normalized(self.sources[source]["native_name"]) == name
                    and (self.sources[source]["release"]["value"] or self.sources[source]["upstream"]["value"])
                    for source in grouped[key]
                )
                if not parent_same_claims and parent_paths and all(
                    any(_within(path, child[2]) for child in children) for path in parent_paths
                ):
                    target_child = min(children, key=lambda item: (item[2].count("/"), item[2]))
                    grouped[target_child].extend(grouped.pop(key))
        for (domain, root_id, root), sources in sorted(grouped.items()):
            identifier = inference_identity("dependency", {
                "source_fingerprint": self.fingerprint, "domain": domain, "root_id": root_id,
                "package_root": root, "name": name,
            })
            originals = [self.sources[value] for value in sorted(sources)]
            same_name = [source for source in originals
                         if _normalized(source["native_name"]) == name]
            local_paths = sorted({path for path in paths for source in sources
                                  if path in self.context[source]["context_paths"]})
            evidence_ids = {ref for source in originals for ref in source["evidence_ids"]}
            for source in sources:
                for path in local_paths:
                    if path in self.context[source]["context_paths"]:
                        evidence_ids.update(self._path_evidence(source, path))
            if same_name:
                candidate = deepcopy(same_name[0])
                for field in ("identity", "release", "upstream"):
                    candidate[field] = _merge_claim([source[field] for source in same_name])
                if (not conservative and local_paths
                        and candidate["identity"]["status"] == "conflicted"
                        and candidate["identity"]["value"] is None
                        and name in {_normalized(alt) for alt in candidate["identity"]["alternatives"]}
                        and self._isolated_locality_identity(domain, root_id, root, name, local_paths, same_name)):
                    local_set = set(local_paths)
                    evidence_ids = {
                        eid for eid in evidence_ids
                        if eid in self.evidence
                        and (self.evidence[eid]["path"] in local_set or self.evidence[eid]["path"] == root)
                    }
                    scoped_id_eids = [
                        eid for eid in candidate["identity"]["evidence_ids"]
                        if eid in evidence_ids
                    ] or sorted(evidence_ids)
                    candidate["identity"] = {
                        "value": name, "status": "inferred",
                        "evidence_ids": sorted(scoped_id_eids), "alternatives": [],
                    }
            else:
                candidate = deepcopy(originals[0])
                candidate.update(metadata={}, repository=None, identity={
                    "value": name, "status": "inferred", "evidence_ids": sorted(evidence_ids),
                    "alternatives": [],
                }, release=_unknown(), upstream=_unknown())
            candidate.update(candidate_id=identifier, native_name=name,
                             evidence_ids=sorted(evidence_ids),
                             observations=_unique([row for source in originals
                                                   for row in source["observations"]
                                                   if row["evidence_id"] in evidence_ids]))
            candidate["metadata"]["curation"] = {
                "schema": CURATION_SCHEMA, "status": "inferred", "domain": domain,
                "source_candidate_ids": sorted(sources), "component_id": component_id,
                "supporting_paths": local_paths, "basis": basis,
                "conservative": conservative,
            }
            if identifier in self.effective:
                previous = self.effective[identifier]
                for field in ("identity", "release", "upstream"):
                    candidate[field] = _merge_claim([previous[field], candidate[field]])
                candidate["evidence_ids"] = sorted(set(previous["evidence_ids"])
                                                   | set(candidate["evidence_ids"]))
                candidate["observations"] = _unique([*previous["observations"],
                                                     *candidate["observations"]])
                prior = previous["metadata"]["curation"]
                current = candidate["metadata"]["curation"]
                for field in ("source_candidate_ids", "supporting_paths"):
                    current[field] = sorted(set(prior[field]) | set(current[field]))
                current["conservative"] |= prior["conservative"]
                current["basis"] = min(prior["basis"], current["basis"])
                candidate["metadata"] = {**previous["metadata"], **candidate["metadata"]}
            if candidate["release"]["status"] == "conflicted":
                candidate["metadata"].pop("version", None)
            if candidate["upstream"]["status"] == "conflicted":
                candidate["metadata"].pop("repository_url", None)
                candidate["repository"] = None
            for field, kind_name in (("identity", "identity_conflict"),
                                     ("release", "version_conflict"),
                                     ("upstream", "repository_conflict")):
                claim = candidate[field]
                if claim["status"] == "conflicted":
                    self.gaps.append({
                        "kind": kind_name, "scope": identifier,
                        "detail": f"curation retained incompatible local {field} claims",
                        "evidence_ids": sorted(claim["evidence_ids"]),
                    })
            self.effective[identifier] = candidate
            component["candidate_ids"] = sorted(set(component["candidate_ids"]) | {identifier})
        component["source_candidate_ids"] = sorted(set(component["source_candidate_ids"])
                                                    | set(identifiers))
        component["supporting_paths"] = sorted(set(component["supporting_paths"]) | set(paths))

    def validate(self, proposal: object, identifiers: list[str]) -> dict[str, Any]:
        if not isinstance(proposal, Mapping):
            raise _InvalidProposal("proposal must be an object")
        try:
            size = len(canonical_json(proposal))
        except NativeInputIntegrityError:
            raise
        except (ValueError, TypeError, RecursionError) as exc:
            raise _InvalidProposal("proposal is not finite JSON") from exc
        if size > self.bounds.max_payload_bytes:
            raise _InvalidProposal("proposal exceeds max_payload_bytes")
        if set(proposal) != {"schema", "input_records", "libraries", "sdk_groups",
                             "rejected_candidate_ids", "uncertain_candidate_ids"}:
            raise _InvalidProposal("proposal has missing or unknown fields")
        if (proposal["schema"] != CURATION_SCHEMA or type(proposal["input_records"]) is not int
                or proposal["input_records"] != len(identifiers)):
            raise _InvalidProposal("proposal schema/input_records mismatch")
        allowed = set(identifiers)
        rejected = set(_strings(proposal["rejected_candidate_ids"], "rejected IDs", self.bounds))
        uncertain = set(_strings(proposal["uncertain_candidate_ids"], "uncertain IDs", self.bounds))
        if not (rejected | uncertain) <= allowed or rejected & uncertain:
            raise _InvalidProposal("rejected/uncertain IDs are unowned or overlap")
        libraries = proposal["libraries"]
        groups = proposal["sdk_groups"]
        if not isinstance(libraries, list) or not isinstance(groups, list):
            raise _InvalidProposal("libraries and sdk_groups must be lists")
        named: dict[str, dict[str, Any]] = {}
        selected: set[str] = set()
        for library in libraries:
            if not isinstance(library, Mapping) or set(library) != {
                    "name", "kind", "candidate_ids", "supporting_paths", "basis"}:
                raise _InvalidProposal("invalid library fields")
            name = _name(library["name"], self.bounds)
            if not isinstance(library["kind"], str) or library["kind"] not in {
                    "library", "sdk-component"}:
                raise _InvalidProposal("invalid library kind")
            _basis(library["basis"], self.bounds)
            refs = set(_strings(library["candidate_ids"], "library IDs", self.bounds, nonempty=True))
            paths = set(_strings(library["supporting_paths"], "library paths", self.bounds,
                                 nonempty=True))
            if not refs <= allowed:
                raise _InvalidProposal("library references unowned candidate IDs")
            owners = {ref: set(self.context[ref]["context_paths"]) for ref in refs}
            outside = sorted(paths - set().union(*owners.values()))
            uncited = sorted(ref for ref, owned in owners.items() if not paths & owned)
            if outside or uncited:
                raise _InvalidProposal(
                    f"library {name} paths are not exact accepted context for its IDs"
                    + _listed("; outside every referenced candidate's context_paths", outside)
                    + _listed("; referenced candidates with no cited context path", uncited))
            for ref in refs:
                if (_normalized(self.sources[ref]["native_name"]) != _normalized(name)
                        and not _named_path(name, sorted(paths & owners[ref]))):
                    raise _InvalidProposal(
                        f"renamed library {name} lacks name-specific path evidence for {ref}")
            key = _normalized(name)
            if key in named:
                # Same-named entries describe one dependency seen from several commands or
                # units; merge them as add_component would, never across kinds.
                previous = named[key]
                if previous["kind"] != library["kind"]:
                    raise _InvalidProposal(f"duplicate library name {name} with conflicting kinds")
                previous["candidate_ids"] = sorted(set(previous["candidate_ids"]) | refs)
                previous["supporting_paths"] = sorted(set(previous["supporting_paths"]) | paths)
                previous["basis"] = min(previous["basis"], library["basis"])
            else:
                named[key] = dict(library)
            selected.update(refs)
        if list(named) != sorted(named):
            raise _InvalidProposal("libraries must be sorted by normalized name")
        if selected & (rejected | uncertain):
            raise _InvalidProposal("selected candidates cannot be rejected or uncertain")
        group_names = []
        for group in groups:
            if not isinstance(group, Mapping) or set(group) != {
                    "name", "component_names", "candidate_ids", "supporting_paths", "basis"}:
                raise _InvalidProposal("invalid SDK group fields")
            group_names.append(_normalized(_name(group["name"], self.bounds)))
            _basis(group["basis"], self.bounds)
            members = _strings(group["component_names"], "group components", self.bounds,
                               nonempty=True)
            keys = [_normalized(member) for member in members]
            if len(keys) < 2 or len(set(keys)) != len(keys) or not set(keys) <= named.keys():
                raise _InvalidProposal("SDK group must reference distinct selected components")
            if any(named[key]["kind"] != "sdk-component" for key in keys):
                raise _InvalidProposal("SDK group member must have sdk-component kind")
            refs = set(_strings(group["candidate_ids"], "group IDs", self.bounds, nonempty=True))
            paths = set(_strings(group["supporting_paths"], "group paths", self.bounds, nonempty=True))
            if (refs != {ref for key in keys for ref in named[key]["candidate_ids"]}
                    or paths != {path for key in keys for path in named[key]["supporting_paths"]}):
                raise _InvalidProposal("SDK group reference/path unions differ from members")
            if not self.coherent_group([named[key] for key in keys]):
                raise _InvalidProposal("prefix similarity lacks coherent SDK packaging context")
        if group_names != sorted(set(group_names)):
            raise _InvalidProposal("SDK groups must be sorted and unique")
        return {**proposal, "libraries": list(named.values()),
                "unaccounted": sorted(allowed - selected - rejected - uncertain)}

    def coherent_group(self, libraries: list[dict[str, Any]]) -> bool:
        common = set.intersection(*[
            {(self.domains[ref], self.sources[ref]["root_id"]) for ref in library["candidate_ids"]}
            for library in libraries
        ])
        if not common:
            return False
        for domain, root_id in sorted(common):
            shared_roots = set.intersection(*[
                {self.sources[ref]["package_root"] for ref in library["candidate_ids"]
                 if (self.domains[ref], self.sources[ref]["root_id"]) == (domain, root_id)}
                for library in libraries
            ])
            if any(root != "." and (PurePosixPath(root).name.casefold() == "sdk"
                                    or PurePosixPath(root).name.casefold() not in _GENERIC)
                   for root in shared_roots):
                return True
            directories = []
            for library in libraries:
                local_paths = {path for ref in library["candidate_ids"]
                               if (self.domains[ref], self.sources[ref]["root_id"]) == (domain, root_id)
                               for path in library["supporting_paths"]
                               if path in self.context[ref]["context_paths"]}
                directories.extend(PurePosixPath(path).parts[:-1] for path in local_paths)
            prefix = []
            for parts in zip(*directories):
                if len(set(parts)) != 1:
                    break
                prefix.append(parts[0])
            meaningful = any(part.casefold() not in _GENERIC for part in prefix)
            packaging = any(part.casefold() in {"include", "includes", "header", "headers", "sdk"}
                            or part.casefold().endswith(("-sdk", "_sdk", ".framework"))
                            for part in prefix)
            if meaningful and packaging:
                return True
        return False

    def apply(self, proposal: dict[str, Any], identifiers: list[str]) -> None:
        selected = set()
        for library in proposal["libraries"]:
            name = _normalized(library["name"])
            component_id = inference_identity("component", {"name": name})
            refs = library["candidate_ids"]
            if (component_id not in self.inferred_components
                    and len(self.inferred_components) >= self.bounds.component_limit):
                for ref in refs:
                    self.preserve(ref, f"component_limit omitted proposed component {name}", bound=True)
                continue
            self.add_component(name, library["kind"], refs, library["supporting_paths"],
                               library["basis"])
            self.inferred_components.add(component_id)
            selected.update(refs)
            for ref in refs:
                self.decisions.append({"candidate_id": ref, "decision": "selected",
                                       "component_id": component_id, "basis": library["basis"]})
        for identifier in sorted(selected):
            original = self.sources[identifier]
            selected_names = {_normalized(library["name"]) for library in proposal["libraries"]
                              if identifier in library["candidate_ids"]}
            protected = any(original[field]["status"] in {"corroborated", "conflicted"}
                            for field in ("identity", "release", "upstream"))
            specific = original["native_name"].casefold() not in _GENERIC and _named_path(
                original["native_name"], [PurePosixPath(path).name
                                          for path in self.context[identifier]["context_paths"]])
            if _normalized(original["native_name"]) not in selected_names and (protected or specific):
                self.preserve(identifier, "independently named or corroborated original retained")
        for identifier in proposal["rejected_candidate_ids"]:
            if any(self.sources[identifier][field]["status"] in {"corroborated", "conflicted"}
                   for field in ("identity", "release", "upstream")):
                self.preserve(identifier, "proposal cannot reject corroborated or conflicted original")
            else:
                self.excluded.add(identifier)
                self.decisions.append({"candidate_id": identifier, "decision": "rejected"})
        for identifier in proposal["uncertain_candidate_ids"]:
            self.preserve(identifier, "proposal marked input uncertain")
        for identifier in proposal["unaccounted"]:
            self.preserve(identifier, "proposal left input unaccounted")
        for group in proposal["sdk_groups"]:
            component_ids = sorted(inference_identity("component", {"name": _normalized(name)})
                                   for name in group["component_names"])
            group_id = inference_identity("sdk-group", {"name": _normalized(group["name"]),
                                                       "component_ids": component_ids})
            if not set(component_ids) <= self.components.keys():
                self.gap(group_id, "curation group omitted because member component was bounded",
                         bound=True)
                continue
            if group_id not in self.groups and len(self.groups) >= self.bounds.group_limit:
                self.gap(group_id, f"curation group_limit: omitted SDK group {group['name']}",
                         bound=True)
                continue
            previous = self.groups.get(group_id)
            self.groups[group_id] = {
                "group_id": group_id, "name": _normalized(group["name"]),
                "component_ids": component_ids,
                "supporting_paths": sorted(set(group["supporting_paths"])
                                           | set(previous["supporting_paths"] if previous else [])),
                "basis": min(previous["basis"], group["basis"]) if previous else group["basis"],
            }

    def _isolated_locality_identity(
        self, domain: str, root_id: str, root: str, name: str,
        local_paths: list[str], same_name: list[NativeCandidate],
    ) -> bool:
        local_set = set(local_paths)
        local_basenames = [PurePosixPath(path).name for path in local_paths]
        own_eids = {
            eid for source in same_name
            for claim_field in ("release", "upstream")
            for eid in source[claim_field]["evidence_ids"]
            if eid in self.evidence and self.evidence[eid]["path"] in local_set
        }
        reverse_aliases = {target: prefix for prefix, target in _MACRO_PREFIX_ALIASES.items()}
        if (
            not own_eids
            and not _named_path(name, local_basenames)
            and not (name in reverse_aliases and _named_path(reverse_aliases[name], local_basenames))
        ):
            return False
        peers = [
            peer for peer_id, peer in self.sources.items()
            if peer["root_id"] == root_id and peer["package_root"] == root
            and self.domains.get(peer_id) == domain and _normalized(peer["native_name"]) != name
        ]
        peer_alts = {_normalized(peer["native_name"]) for peer in peers}
        for peer in peers:
            alt = _normalized(peer["native_name"])
            for claim_field in ("release", "upstream"):
                for eid in peer[claim_field]["evidence_ids"]:
                    if eid in self.evidence and self.evidence[eid]["path"] in local_set:
                        return False
            if _named_path(alt, local_basenames) or (
                alt in reverse_aliases and _named_path(reverse_aliases[alt], local_basenames)
            ):
                return False
        if peer_alts:
            for ev in self.evidence.values():
                if ev["domain"] == domain and ev["root_id"] == root_id and ev["path"] in local_set:
                    if _evidence_peer_owners(ev, peer_alts, reverse_aliases):
                        return False
        return True

    def batch(self, identifiers: list[str], propose: Propose | None) -> None:
        payload = self.payload(identifiers)
        budget_fn = getattr(propose, "payload_byte_limit", None)
        payload_limit = int(budget_fn("curate")) if callable(budget_fn) else self.bounds.max_payload_bytes
        if len(canonical_json(payload)) > payload_limit:
            if len(identifiers) > 1:
                middle = len(identifiers) // 2
                self.batch(identifiers[:middle], propose)
                self.batch(identifiers[middle:], propose)
            else:
                self.preserve(identifiers[0], "max_payload_bytes omitted input context", bound=True)
            return
        if self.calls >= self.bounds.max_calls:
            for identifier in identifiers:
                self.preserve(identifier, "max_calls omitted input batch", bound=True)
            return
        if propose is None:
            for identifier in identifiers:
                self.preserve(identifier, "proposer unavailable")
            return
        self.calls += 1
        over_cap: NativeInferenceOverCap | None = None
        validated_holder: list[dict[str, Any]] = []
        from .native_inference_runtime import NativeProposer

        def _validate_in_proposer(raw_proposal: Mapping[str, Any]) -> None:
            validated_holder.clear()
            validated_holder.append(self.validate(raw_proposal, identifiers))

        try:
            if isinstance(propose, NativeProposer):
                proposal = propose("curate", payload, validate=_validate_in_proposer)
            else:
                proposal = propose("curate", payload)
        except NativeInferenceOverCap as exc:
            # The reply exists; whether it is worth keeping is decided by validation below.
            over_cap, proposal = exc, exc.proposal
        except NativeInferenceError as exc:
            for identifier in identifiers:
                self.preserve(identifier, f"proposal failed ({exc.kind}): {exc}")
            return
        try:
            validated = validated_holder[0] if validated_holder else self.validate(proposal, identifiers)
        except _InvalidProposal as exc:
            suffix = f"; {over_cap}" if over_cap is not None else ""
            for identifier in identifiers:
                self.preserve(identifier, f"invalid proposal: {exc}{suffix}")
            return
        if over_cap is not None:
            self.budget_gap(identifiers, over_cap)
        self.apply(validated, identifiers)

    def budget_gap(self, identifiers: list[str], over_cap: NativeInferenceOverCap) -> None:
        """Name the batch whose validated decisions were kept although the reply exceeded the output cap."""
        refs = {ref for identifier in identifiers for ref in self.sources[identifier]["evidence_ids"]}
        detail = (f"curation model_token_cap: kept the validated proposal for {len(identifiers)} candidates; "
                  f"the reply used {over_cap.tokens} of {over_cap.cap} {over_cap.dimension} tokens")
        self.gaps.append({
            "kind": "bounds", "scope": inference_identity("curation-batch", {"candidate_ids": sorted(identifiers)}),
            "detail": detail.encode()[:self.bounds.field_bytes].decode("utf-8", errors="ignore"),
            "evidence_ids": sorted(refs),
        })

    def _reconcile_locality_components(self) -> None:
        by_locality: dict[tuple[str, str, str], list[NativeCandidate]] = defaultdict(list)
        for cand in self.effective.values():
            curation = cand["metadata"]["curation"]
            by_locality[curation["domain"], cand["root_id"], cand["package_root"]].append(cand)
        reverse_aliases = {target: prefix for prefix, target in _MACRO_PREFIX_ALIASES.items()}
        touched_components: set[str] = set()
        for (domain, root_id, root), eff_cands in sorted(by_locality.items()):
            if len(eff_cands) < 2 or root.startswith("@command/"):
                continue
            local_source_ids = [
                sid for sid, src in self.sources.items()
                if self.domains.get(sid) == domain
                and src["root_id"] == root_id
                and src["package_root"] == root
            ]
            if any(sid in self.omitted for sid in local_source_ids):
                continue
            by_name = {cand["native_name"]: cand for cand in sorted(eff_cands, key=lambda row: row["native_name"])}
            peer_names = sorted(by_name)
            if len(peer_names) < 2:
                continue
            peer_set = set(peer_names)
            local_sources = [self.sources[sid] for sid in sorted(local_source_ids)]
            # An uncertain source keeps its own row: a name that only the model gave must not take its files.
            if any(sid in self.uncertain for sid in local_source_ids) and not (
                    {_normalized(name) for name in peer_set}
                    <= {_normalized(src["native_name"]) for src in local_sources}):
                continue
            cand_pools: dict[str, set[str]] = {}
            for cname in peer_names:
                cand = by_name[cname]
                explicit_paths = set(cand["metadata"]["curation"]["supporting_paths"])
                if explicit_paths:
                    cand_pools[cname] = explicit_paths
                else:
                    cand_pools[cname] = {
                        path
                        for sid in cand["metadata"]["curation"]["source_candidate_ids"]
                        if sid in self.context
                        for path in self.context[sid]["context_paths"]
                        if (domain, root_id, path) in self.files
                    }
            if any(not cand_pools[cname] for cname in peer_names):
                continue
            all_paths = sorted(set().union(*cand_pools.values()))
            root_leaf = PurePosixPath(root).name if root != "." and not root.startswith("@command/") else ""
            root_owners = [cname for cname in peer_names if root_leaf and _named_path(cname, [root_leaf])]
            enclosing_owner = root_owners[0] if len(root_owners) == 1 else None

            partitioned: dict[str, set[str]] = {cname: set() for cname in peer_names}
            direct_ev_paths_by_peer: dict[str, set[str]] = {cname: set() for cname in peer_names}
            shared_multi_owner_paths: set[str] = set()
            aborted = False
            for path in all_paths:
                citers = [cname for cname in peer_names if path in cand_pools[cname]]
                ev_owners: set[str] = set()
                for src in local_sources:
                    sname = _normalized(src["native_name"])
                    if sname in peer_set:
                        for claim_field in ("release", "upstream"):
                            for eid in src[claim_field]["evidence_ids"]:
                                if eid in self.evidence and self.evidence[eid]["path"] == path:
                                    ev_owners.add(sname)
                for ev in self.evidence.values():
                    if ev["domain"] == domain and ev["root_id"] == root_id and ev["path"] == path:
                        ev_owners.update(_evidence_peer_owners(ev, peer_set, reverse_aliases))
                if len(ev_owners) > 1:
                    shared_multi_owner_paths.add(path)
                    continue
                if len(ev_owners) == 1:
                    owner = next(iter(ev_owners))
                    if owner in citers:
                        partitioned[owner].add(path)
                        direct_ev_paths_by_peer[owner].add(path)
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
                    if exact_matches[0] in citers:
                        partitioned[exact_matches[0]].add(path)
                    continue

                rel_stems = [
                    re.sub(r"[^a-z0-9]", "", PurePosixPath(part).stem.casefold())
                    for part in rel_path.split("/")
                    if part.casefold() not in _GENERIC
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
                    if top_owners[0] in citers:
                        partitioned[top_owners[0]].add(path)
                    continue

                if len(citers) == 1:
                    partitioned[citers[0]].add(path)
                elif enclosing_owner is not None and enclosing_owner in citers:
                    if (
                        not by_name[enclosing_owner]["metadata"]["curation"]["conservative"]
                        or PurePosixPath(path).suffix.casefold() not in _HEADERS
                    ):
                        partitioned[enclosing_owner].add(path)

            if aborted or any(not partitioned[cname] for cname in peer_names):
                continue
            if sum(len(paths) for paths in partitioned.values()) != len(set().union(*partitioned.values())):
                continue
            if any(
                by_name[cname]["metadata"]["curation"]["conservative"]
                and not any(
                    _is_specific_code_or_metadata_file(
                        p, root, cname, reverse_aliases, direct_ev_paths_by_peer[cname]
                    )
                    for p in partitioned[cname]
                )
                for cname in peer_names
            ):
                continue
            if not all(
                self._isolated_locality_identity(
                    domain,
                    root_id,
                    root,
                    cname,
                    sorted(partitioned[cname]),
                    [src for src in local_sources if _normalized(src["native_name"]) == cname],
                )
                for cname in peer_names
            ):
                continue

            resolved_ids: set[str] = set()
            for cname in peer_names:
                cand = by_name[cname]
                scoped_paths = sorted(partitioned[cname])
                local_set = set(scoped_paths)
                same_name = [src for src in local_sources if _normalized(src["native_name"]) == cname]
                cand["metadata"]["curation"]["supporting_paths"] = scoped_paths
                cand["metadata"]["curation"]["disambiguated"] = True
                for claim_field in ("release", "upstream"):
                    kept_claim_eids = [
                        eid for eid in cand[claim_field]["evidence_ids"]
                        if eid in self.evidence
                        and self.evidence[eid]["path"] not in shared_multi_owner_paths
                        and (
                            self.evidence[eid]["path"] in local_set
                            or self.evidence[eid]["domain"] == "run"
                        )
                    ]
                    if cand[claim_field]["evidence_ids"] and not kept_claim_eids:
                        cand[claim_field] = _unknown()
                        if claim_field == "release":
                            cand["metadata"].pop("version", None)
                        else:
                            cand["metadata"].pop("repository_url", None)
                            cand["repository"] = None
                    elif kept_claim_eids != cand[claim_field]["evidence_ids"]:
                        cand[claim_field]["evidence_ids"] = kept_claim_eids
                eids = set(cand["evidence_ids"])
                for sid in cand["metadata"]["curation"]["source_candidate_ids"]:
                    if sid in self.context:
                        for path in scoped_paths:
                            if path in self.context[sid]["context_paths"]:
                                eids.update(self._path_evidence(sid, path))
                own_run_eids = {
                    eid for src in (same_name or local_sources)
                    for eid in src["evidence_ids"]
                    if eid in self.evidence and self.evidence[eid]["domain"] == "run"
                }
                claim_eids = (
                    set(cand["release"]["evidence_ids"]) | set(cand["upstream"]["evidence_ids"])
                )
                scoped_eids = sorted(
                    eid for eid in eids
                    if eid in self.evidence
                    and self.evidence[eid]["path"] not in shared_multi_owner_paths
                    and (
                        self.evidence[eid]["path"] in local_set
                        or self.evidence[eid]["path"] == root
                        or eid in own_run_eids
                        or eid in claim_eids
                    )
                )
                cand["evidence_ids"] = scoped_eids
                cand["observations"] = _unique([
                    row for row in cand["observations"]
                    if row["evidence_id"] in set(scoped_eids)
                ])
                if (
                    cand["identity"]["status"] == "conflicted"
                    and cand["identity"]["value"] is None
                    and cname in {_normalized(alt) for alt in cand["identity"]["alternatives"]}
                ):
                    scoped_id_eids = (
                        [eid for eid in cand["identity"]["evidence_ids"] if eid in set(scoped_eids)]
                        or scoped_eids
                    )
                    cand["identity"] = {
                        "value": cname,
                        "status": "inferred",
                        "evidence_ids": sorted(set(scoped_id_eids)),
                        "alternatives": [],
                    }
                    resolved_ids.add(cand["candidate_id"])
                touched_components.add(cand["metadata"]["curation"]["component_id"])
            if resolved_ids:
                self.gaps = [
                    gap for gap in self.gaps
                    if not (
                        gap["kind"] == "identity_conflict"
                        and gap["scope"] in resolved_ids
                        and gap["detail"] == "curation retained incompatible local identity claims"
                    )
                ]
        for component_id in sorted(touched_components):
            comp = self.components.get(component_id)
            if comp is not None and comp["candidate_ids"]:
                comp["supporting_paths"] = sorted({
                    path
                    for cid in comp["candidate_ids"]
                    for path in self.effective[cid]["metadata"]["curation"]["supporting_paths"]
                })
        if touched_components:
            for group in self.groups.values():
                if set(group["component_ids"]) & touched_components:
                    group["supporting_paths"] = sorted({
                        path
                        for cid in group["component_ids"]
                        if cid in self.components
                        for path in self.components[cid]["supporting_paths"]
                    })

    def finish(self) -> CurationResult:
        self._reconcile_locality_components()
        discovery = self.discovery
        memberships: dict[str, set[str]] = defaultdict(set)
        for group in self.groups.values():
            for component_id in group["component_ids"]:
                memberships[component_id].add(group["group_id"])
        for component_id, component in self.components.items():
            for identifier in component["candidate_ids"]:
                self.effective[identifier]["metadata"]["curation"]["sdk_group_ids"] = sorted(
                    memberships[component_id])
        discovery["candidates"] = sorted(self.effective.values(), key=lambda row: row["candidate_id"])
        discovery["evidence"] = [self.evidence[key] for key in sorted(self.evidence)]
        resolved_roots: set[str] = set()
        by_root: dict[tuple[str, str], list[NativeCandidate]] = defaultdict(list)
        for source in self.sources.values():
            by_root[source["root_id"], source["package_root"]].append(source)
        for (root_id, root), root_sources in by_root.items():
            if not any(src["identity"]["status"] == "conflicted" for src in root_sources):
                continue
            if any(src["candidate_id"] in self.omitted for src in root_sources):
                continue
            eff_at_root = [
                cand for cand in self.effective.values()
                if cand["root_id"] == root_id and cand["package_root"] == root
            ]
            if not eff_at_root or any(
                cand["identity"]["status"] == "conflicted"
                or (
                    cand["metadata"].get("curation", {}).get("conservative", True)
                    and not cand["metadata"].get("curation", {}).get("disambiguated", False)
                )
                for cand in eff_at_root
            ):
                continue
            path_sets = [set(cand["metadata"]["curation"]["supporting_paths"]) for cand in eff_at_root]
            if all(bool(ps) for ps in path_sets) and sum(len(ps) for ps in path_sets) == len(set().union(*path_sets)):
                other_roots = [
                    other_sources for (other_rid, other_r), other_sources in by_root.items()
                    if other_r == root and other_rid != root_id
                ]
                if not any(
                    any(cand["identity"]["status"] == "conflicted" for cand in self.effective.values()
                        if cand["root_id"] == src["root_id"] and cand["package_root"] == root)
                    for other_sources in other_roots for src in other_sources
                ):
                    resolved_roots.add(root)
        retained_gaps = [
            item for item in discovery["gaps"]
            if not (
                item["scope"] in resolved_roots
                and (item["kind"], item["detail"]) in {
                    ("identity_conflict", "multiple package names at one locality"),
                    ("identity_conflict", "incompatible literal claims retained"),
                    ("ambiguous_root", "multiple package identities share a locality"),
                }
            )
        ]
        discovery["gaps"] = _unique([*retained_gaps, *self.gaps])
        for field in ("identity", "release"):
            prefix = "identities_" if field == "identity" else "releases_"
            for status in ("unknown", "inferred", "corroborated", "conflicted"):
                key = prefix + status
                discovery["metrics"][key] = sum(candidate[field]["status"] == status
                                                 for candidate in discovery["candidates"])
        discovery["metrics"]["candidates_total"] = len(discovery["candidates"])
        for key in discovery["metrics"].keys() & discovery["coverage"].keys():
            discovery["coverage"][key] = discovery["metrics"][key]
        metrics = {
            "input_candidates": len(self.sources), "curated_components": len(self.components),
            "sdk_groups": len(self.groups), "excluded_candidates": len(self.excluded),
            "uncertain_candidates": len(self.uncertain), "omitted_candidates": len(self.omitted),
            "omitted_files": len(self.omitted_files),
        }
        discovery["coverage"]["curation"] = {"schema": CURATION_SCHEMA, **metrics,
                                             "grouping_status": "inferred"}
        return {
            "schema": CURATION_SCHEMA, "discovery": discovery,
            "components": sorted(self.components.values(), key=lambda row: (row["name"],
                                                                           row["component_id"])),
            "sdk_groups": sorted(self.groups.values(), key=lambda row: (row["name"], row["group_id"])),
            "decisions": _unique(self.decisions), "gaps": _unique(self.gaps), "metrics": metrics,
        }


DEFAULT_CURATION_WORKERS = 4


@dataclass
class _CurationBatchOutcome:
    kind: Literal["apply", "preserve"]
    identifiers: list[str]
    validated: dict[str, Any] | None = None
    over_cap: NativeInferenceOverCap | None = None
    reason: str = ""
    bound: bool = False
    child_proposer: Any = None
    fatal_error: BaseException | None = None


def _prepare_parallel_proposer_bundles(propose: Any) -> dict[str, tuple[str, str]]:
    from .native_inference_runtime import NativeProposer

    if not isinstance(propose, NativeProposer):
        return {}
    try:
        from appsec_review.guidance.compose import pin_bundle, render_prompt
        from appsec_review.guidance.workers import worker_bundle

        propose._check_model()
        curation_bundle = (
            propose._bundles["native_curation"]
            if "native_curation" in propose._bundles
            else worker_bundle(propose.repository_root, "native_curation")
        )
        digest = pin_bundle(propose.run_root, curation_bundle)["bundle_sha256"]
        return {"curate": (render_prompt(curation_bundle), digest)}
    except Exception:
        return {}


def _fork_batch_proposer(propose: Any, pinned_guidance: Mapping[str, tuple[str, str]]) -> tuple[Propose, Any]:
    from .native_inference_runtime import NativeProposer

    if not isinstance(propose, NativeProposer):
        return propose, None

    class _BatchNativeProposer(NativeProposer):
        def _guidance(self, task: str, *, stage: str | None = None) -> tuple[str, str]:
            key = stage or ("curate" if task == "native_component_curation" else "plan")
            cached = pinned_guidance.get(key)
            if cached is not None:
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


def _merge_batch_proposer(parent: Any, child: Any) -> None:
    if parent is None or child is None:
        return
    for digest in child.guidance_hashes:
        if digest not in parent.guidance_hashes:
            parent.guidance_hashes.append(digest)
    parent.artifacts.extend(child.artifacts)
    parent._usage.extend(child._usage)
    for key, value in child.metrics.items():
        parent.metrics[key] += value


def _partition_curation_leaf_batches(
    curation: _Curation,
    eligible: list[str],
    *,
    batch_size: int,
    propose: Propose | None,
) -> list[tuple[Literal["oversize_payload", "call"], list[str], dict[str, Any] | None]]:
    budget_fn = getattr(propose, "payload_byte_limit", None)
    steps: list[tuple[Literal["oversize_payload", "call"], list[str], dict[str, Any] | None]] = []

    def visit(identifiers: list[str]) -> None:
        payload = curation.payload(identifiers)
        payload_limit = int(budget_fn("curate")) if callable(budget_fn) else curation.bounds.max_payload_bytes
        if len(canonical_json(payload)) > payload_limit:
            if len(identifiers) > 1:
                middle = len(identifiers) // 2
                visit(identifiers[:middle])
                visit(identifiers[middle:])
            else:
                steps.append(("oversize_payload", identifiers, None))
            return
        steps.append(("call", identifiers, payload))

    for offset in range(0, len(eligible), batch_size):
        visit(eligible[offset:offset + batch_size])
    return steps


def curate_native_components(
    discovery: DiscoveryResult, files: Sequence[NativeFile], *,
    propose: Propose | None, bounds: NativeInferenceBounds, max_output_tokens: int | None = None,
    max_workers: int = DEFAULT_CURATION_WORKERS,
) -> CurationResult:
    """Curate names and inferred SDK families without I/O or transport.

    The callback receives a detached, byte-bounded context and must return ``CURATION_SCHEMA``.
    Its ``input_records`` is the integer batch size; proposal references always use input IDs.
    Returned components instead reference effective, domain-local candidate IDs. Bounds limit
    inference, never the retention of conservative originals and corroborated claims. With the
    configured ``max_output_tokens`` each batch is also sized so one reply's decisions fit the cap
    (``curation_batch_size``); a validated reply that still exceeds it is kept under a budget gap.
    Independent batches execute across ``PublicationThreadPoolExecutor(max_workers=max_workers)``
    and reassemble in canonical ``0..N-1`` batch order on the main thread before locality
    reconciliation so outputs remain byte-identical to ``max_workers=1``.
    """
    if not isinstance(bounds, NativeInferenceBounds) or (propose is not None and not callable(propose)):
        raise ValueError("NativeInferenceBounds and a callable proposer (or None) are required")
    if type(max_workers) is not int or max_workers < 1:
        raise ValueError("max_workers must be a positive integer")
    batch_size = curation_batch_size(bounds, max_output_tokens)
    curation = _Curation(discovery, files, bounds)
    identifiers = sorted(curation.sources)
    eligible = []
    for identifier in identifiers:
        context = curation.make_context(identifier)
        if _oversized_field(context, bounds.field_bytes):
            curation.preserve(identifier, "field_bytes omitted oversized input context", bound=True)
        else:
            eligible.append(identifier)

    if propose is None or max_workers == 1:
        for offset in range(0, len(eligible), batch_size):
            curation.batch(eligible[offset:offset + batch_size], propose)
        return curation.finish()

    leaf_steps = _partition_curation_leaf_batches(
        curation, eligible, batch_size=batch_size, propose=propose
    )
    admitted_indices: list[int] = []
    budget_lock = threading.Lock()
    reserved_calls = 0
    completed_calls = 0
    step_dispositions: list[Literal["oversize_payload", "max_calls", "call"]] = []
    for step_kind, _chunk_ids, _payload in leaf_steps:
        if step_kind == "oversize_payload":
            step_dispositions.append("oversize_payload")
        else:
            with budget_lock:
                if reserved_calls >= bounds.max_calls:
                    step_dispositions.append("max_calls")
                else:
                    reserved_calls += 1
                    step_dispositions.append("call")
                    admitted_indices.append(len(step_dispositions) - 1)

    if len(admitted_indices) <= 1:
        for offset in range(0, len(eligible), batch_size):
            curation.batch(eligible[offset:offset + batch_size], propose)
        return curation.finish()

    bundles = _prepare_parallel_proposer_bundles(propose)

    def _execute_batch(step_index: int) -> _CurationBatchOutcome:
        nonlocal completed_calls
        _kind, batch_ids, batch_payload = leaf_steps[step_index]
        assert batch_payload is not None
        batch_propose, child_proposer = _fork_batch_proposer(propose, bundles)
        over_cap: NativeInferenceOverCap | None = None
        validated_holder: list[dict[str, Any]] = []
        from .native_inference_runtime import NativeProposer

        def _validate_in_proposer(raw_proposal: Mapping[str, Any]) -> None:
            validated_holder.clear()
            validated_holder.append(curation.validate(raw_proposal, batch_ids))

        try:
            if isinstance(batch_propose, NativeProposer):
                proposal = batch_propose("curate", batch_payload, validate=_validate_in_proposer)
            else:
                proposal = batch_propose("curate", batch_payload)
        except NativeInferenceOverCap as exc:
            over_cap, proposal = exc, exc.proposal
        except NativeInferenceError as exc:
            with budget_lock:
                completed_calls += 1
            return _CurationBatchOutcome(
                kind="preserve",
                identifiers=batch_ids,
                reason=f"proposal failed ({exc.kind}): {exc}",
                child_proposer=child_proposer,
            )
        except BaseException as exc:
            with budget_lock:
                completed_calls += 1
            return _CurationBatchOutcome(
                kind="preserve",
                identifiers=batch_ids,
                child_proposer=child_proposer,
                fatal_error=exc,
            )

        with budget_lock:
            completed_calls += 1
        try:
            validated = validated_holder[0] if validated_holder else curation.validate(proposal, batch_ids)
        except _InvalidProposal as exc:
            suffix = f"; {over_cap}" if over_cap is not None else ""
            return _CurationBatchOutcome(
                kind="preserve",
                identifiers=batch_ids,
                reason=f"invalid proposal: {exc}{suffix}",
                child_proposer=child_proposer,
            )
        except BaseException as exc:
            return _CurationBatchOutcome(
                kind="preserve",
                identifiers=batch_ids,
                child_proposer=child_proposer,
                fatal_error=exc,
            )
        return _CurationBatchOutcome(
            kind="apply",
            identifiers=batch_ids,
            validated=validated,
            over_cap=over_cap,
            child_proposer=child_proposer,
        )

    worker_count = min(max_workers, len(admitted_indices))
    outcomes_by_step: dict[int, _CurationBatchOutcome] = {}
    with PublicationThreadPoolExecutor(
        max_workers=worker_count, thread_name_prefix="dep-curate"
    ) as pool:
        futures = {
            step_idx: pool.submit(_execute_batch, step_idx)
            for step_idx in admitted_indices
        }
        for step_idx in admitted_indices:
            outcomes_by_step[step_idx] = futures[step_idx].result()

    for step_idx, (_step_kind, batch_ids, _payload) in enumerate(leaf_steps):
        disp = step_dispositions[step_idx]
        if disp == "oversize_payload":
            curation.preserve(batch_ids[0], "max_payload_bytes omitted input context", bound=True)
            continue
        if disp == "max_calls":
            for identifier in batch_ids:
                curation.preserve(identifier, "max_calls omitted input batch", bound=True)
            continue
        outcome = outcomes_by_step[step_idx]
        _merge_batch_proposer(propose, outcome.child_proposer)
        curation.calls += 1
        if outcome.fatal_error is not None:
            raise outcome.fatal_error
        if outcome.kind == "preserve":
            for identifier in batch_ids:
                curation.preserve(identifier, outcome.reason, bound=outcome.bound)
        else:
            assert outcome.validated is not None
            if outcome.over_cap is not None:
                curation.budget_gap(batch_ids, outcome.over_cap)
            curation.apply(outcome.validated, batch_ids)

    return curation.finish()


__all__ = ["DEFAULT_CURATION_WORKERS", "curate_native_components", "curation_batch_size"]
