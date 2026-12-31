"""Accepted intake from the filtered issue stream and bounded index-to-run-workspace source resolution."""
from __future__ import annotations

from collections.abc import Iterable, Sequence
import hashlib
from pathlib import Path, PurePosixPath
from typing import Any, Callable, Mapping

from appsec_review.config.remediation import RemediationBounds
from appsec_review.graph.bounds import compiled_function_has_no_guard
from appsec_review.jobs.bound_artifacts import read_bound_json, source_context_core
from appsec_review.jobs.completion_contracts import FindingBinding
from appsec_review.jobs.job_inference_security_review.schemas import SCHEMA_DIRECTORY, SchemaSet
from appsec_review.jobs.job_poc_generation.buildctx import AcceptedBuilds
from appsec_review.jobs.job_remediation_planning.prioritization import (
    _AUTHORITATIVE_SEVERITY_PROVIDERS,
    _clean_severity,
    _normalized_severity,
    finding_risk_sort_key,
    rank_findings_risk_first,
)
from appsec_review.retrieval.core import RetrievalGap, retrieval_caller
from appsec_review.retrieval.workers import open_worker_core
from appsec_review.review.issue_stream import GATE_NOT_IN_THIS_RUN, filtered_by_id
from appsec_review.review.models import IntegrityError
from appsec_review.review.secret_redaction import redact_source_line
from .patches import PatchError, relative_path, safe_file

_PLANNED_STATES = frozenset({"confirmed", "supported"})
_COMPILED_SOURCE_SUFFIXES = frozenset({
    ".c", ".cc", ".cpp", ".cxx", ".c++",
    ".h", ".hh", ".hpp", ".hxx", ".inl", ".ipp",
    ".rs", ".go",
})
_PEELF_DISSECTION_PRODUCER = "tool-exe-viewer:peelf_dissection/1"
_MAX_COMPILED_BINARY_FACTS = 8
_MAX_LOCAL_BUFFERS = 8
_MAX_DOMINATING_GUARDS = 6


def _severity_fields(run_root: Path, pkg: Mapping[str, Any], raw_club: Any) -> dict[str, Any]:
    """Severity fields the accepted projection leaves out: from the club's finding, then the package on disk."""
    fields: dict[str, Any] = {}
    if isinstance(raw_club, Mapping):
        for key in ("severity", "technical_severity", "standalone_severity", "severity_floor", "composed_severity"):
            if key not in pkg and isinstance(raw_club.get(key), str) and raw_club[key].strip():
                fields[key] = raw_club[key]
        if "lead_severities" not in pkg and isinstance(raw_club.get("lead_severities"), list):
            fields["lead_severities"] = list(raw_club["lead_severities"])
    if (
        pkg.get("state") == "supported"
        and ("lead_severities" not in pkg or "composed_severity" not in pkg)
        and isinstance(pkg.get("path"), str)
        and isinstance(pkg.get("sha256"), str)
        and (run_root / pkg["path"]).is_file()
    ):
        try:
            document = read_bound_json(run_root, {"path": pkg["path"], "sha256": pkg["sha256"]})
        except ValueError:
            document = None
        if isinstance(document, Mapping):
            for key, kind in (("lead_severities", list), ("composed_severity", str)):
                if key not in pkg and key not in fields and isinstance(document.get(key), kind):
                    fields[key] = document[key]
    return fields


def merge_promoted_club_review(
    run_root: Path,
    verified: Mapping[str, Any],
    *,
    max_packages: int | None = None,
) -> dict[str, Any]:
    from appsec_review.jobs.accepted_review import merge_promoted_club_into_verified_review
    from appsec_review.jobs.job_inference_security_review.independent_club_bridge import (
        load_promoted_club_findings,
    )

    augmented = merge_promoted_club_into_verified_review(
        run_root,
        verified,
        max_packages=max_packages,
    )
    promoted = load_promoted_club_findings(run_root)
    if augmented.get("packages"):
        updated_pkgs: list[Mapping[str, Any]] = []
        mutated = False
        resolved_run = Path(run_root).resolve()
        for pkg in augmented["packages"]:
            fid = str(pkg.get("finding_package_id") or "")
            raw_club = promoted.findings.get(fid) if promoted.findings else None
            extra_fields = _severity_fields(resolved_run, pkg, raw_club)
            if extra_fields:
                updated_pkgs.append({**pkg, **extra_fields})
                mutated = True
            else:
                updated_pkgs.append(pkg)
        if mutated:
            augmented["packages"] = updated_pkgs
    rel_map = dict(augmented.get("_promoted_club_relations") or {})
    merged_cids = {str(item.get("claim_id") or "") for item in augmented.get("packages", ()) if item.get("claim_id")}
    for cid, rows in sorted(promoted.relations_by_claim.items()):
        if cid in merged_cids and cid not in rel_map:
            rel_map[cid] = list(rows)
    missing_club_cids = {
        str(f_doc.get("claim_id") or "")
        for f_doc in promoted.findings.values()
        if str(f_doc.get("claim_id") or "") in merged_cids
        and str(f_doc.get("claim_id") or "") not in rel_map
    }
    if missing_club_cids:
        for cid, rows in sorted(_load_club_report_relations(run_root, missing_club_cids).items()):
            if cid not in rel_map:
                rel_map[cid] = rows
    if rel_map:
        augmented["_promoted_club_relations"] = rel_map
    return augmented


def _load_club_report_relations(run_root: Path, wanted_claim_ids: set[str]) -> dict[str, list[dict[str, Any]]]:
    if not wanted_claim_ids:
        return {}
    from dataclasses import replace as _replace
    from appsec_review.jobs.artifacts import INDEPENDENT_CLUB_VERIFICATION
    from appsec_review.jobs.bound_artifacts import artifact_ref
    from appsec_review.jobs.job_inference_security_review.independent_club_bridge import (
        INDEPENDENT_CLUB_VERIFICATION_SCHEMA,
        _pinned_handoff_verification_ref,
    )
    from appsec_review.jobs.job_poc_generation.candidates import ENTITY_ID
    from appsec_review.review.capability import TOOL_OBSERVATION_PREFIX
    from appsec_review.runtime.artifacts import resolve_artifact_inputs

    resolved_root = Path(run_root).resolve()
    resolved_inputs = resolve_artifact_inputs(
        resolved_root,
        _replace(INDEPENDENT_CLUB_VERIFICATION, optional=True),
    )
    report_items = [item for item in resolved_inputs if item.relative_path == "report.json"]
    if len(report_items) != 1:
        return {}
    report_item = report_items[0]
    pinned_ref = _pinned_handoff_verification_ref(resolved_root)
    if pinned_ref is not None:
        if (resolved_root / pinned_ref["path"]).resolve() != report_item.path.resolve():
            raise IntegrityError("independent_club_verification report.json disagrees with accepted review handoff")
        report_ref = pinned_ref
    else:
        report_ref = artifact_ref(resolved_root, report_item.path)
    report_doc = read_bound_json(resolved_root, report_ref)
    if (
        not isinstance(report_doc, Mapping)
        or report_doc.get("schema") != INDEPENDENT_CLUB_VERIFICATION_SCHEMA
        or report_doc.get("sast_blind") is not True
    ):
        return {}
    resolved_map: dict[str, list[dict[str, Any]]] = {}
    for prop in report_doc.get("propositions") or ():
        if not isinstance(prop, Mapping):
            continue
        cid = str(prop.get("claim_id") or "")
        if cid not in wanted_claim_ids:
            continue
        raw_rels = prop.get("resolved_relations")
        if not isinstance(raw_rels, list):
            continue
        valid_rows: list[dict[str, Any]] = []
        for r_row in raw_rels:
            if not isinstance(r_row, Mapping) or r_row.get("claim_id") != cid:
                continue
            ent_id = str(r_row.get("entity_id") or "")
            if not ENTITY_ID.fullmatch(ent_id) or ent_id.startswith(TOOL_OBSERVATION_PREFIX):
                continue
            valid_rows.append(dict(r_row))
        if valid_rows:
            resolved_map[cid] = valid_rows
    return resolved_map


def load_review(run_root: Path, repository_root: Path, bounds: RemediationBounds) -> dict[str, Any]:
    from appsec_review.jobs.accepted_review import load_accepted_review
    verified = load_accepted_review(run_root, SchemaSet(repository_root / SCHEMA_DIRECTORY),
                                    max_packages=bounds.max_packages).document
    if verified["run_id"] != run_root.name:
        raise IntegrityError("remediation review run identity mismatch")
    return merge_promoted_club_review(run_root, verified, max_packages=bounds.max_packages)


_LEAD_SEVERITY_RANK: Mapping[str, int] = {
    "critical": 5,
    "high": 4,
    "medium": 3,
    "low": 2,
    "informational": 1,
}


def _lead_severities_max(finding: Mapping[str, Any]) -> str | None:
    lead_sevs = finding.get("lead_severities")
    if not isinstance(lead_sevs, Sequence) or isinstance(lead_sevs, (str, bytes)):
        return None
    best: str | None = None
    best_rank = 0
    for entry in lead_sevs:
        if not isinstance(entry, Mapping):
            continue
        rec = entry.get("severity_record") if isinstance(entry.get("severity_record"), Mapping) else entry
        eff_raw = rec.get("effective")
        cand = _clean_severity(eff_raw.get("value") if isinstance(eff_raw, Mapping) else eff_raw)
        if cand is None:
            orig_raw = rec.get("original")
            cand = _clean_severity(
                orig_raw.get("reported_severity")
                if isinstance(orig_raw, Mapping)
                else rec.get("reported_severity")
            )
        if cand is not None:
            rk = _LEAD_SEVERITY_RANK.get(cand, 0)
            if rk > best_rank:
                best_rank = rk
                best = cand
    return best


def _admitted_supported_severity(finding: Mapping[str, Any]) -> str | None:
    sev = _normalized_severity(finding)
    if sev in {"critical", "high"}:
        return sev
    if sev != "unknown":
        return None
    block = finding.get("ship_block")
    if isinstance(block, Mapping):
        floor_sev = _clean_severity(block.get("technical_severity_floor"))
        if floor_sev is None:
            sb_inputs = block.get("inputs")
            sb_tech = sb_inputs.get("technical_severity") if isinstance(sb_inputs, Mapping) else None
            if isinstance(sb_tech, Mapping):
                floor_sev = _clean_severity(sb_tech.get("severity_floor"))
        if floor_sev in {"critical", "high"}:
            return floor_sev
        missing_factors = block.get("missing_factors")
        if (
            block.get("technical_severity") is None
            and isinstance(missing_factors, Sequence)
            and not isinstance(missing_factors, (str, bytes))
            and "unscored_independent_club_finding" in missing_factors
        ):
            for key in ("technical_severity", "severity", "standalone_severity", "severity_floor"):
                direct = _clean_severity(finding.get(key))
                if direct in {"critical", "high"}:
                    return direct
    scores = finding.get("scores")
    if isinstance(scores, Sequence) and not isinstance(scores, (str, bytes)):
        auth_floors: list[str] = []
        for entry in scores:
            if not isinstance(entry, Mapping):
                continue
            provider = entry.get("provider")
            dim = entry.get("technical_severity")
            if not isinstance(provider, Mapping) or not (
                provider.get("implementation") in _AUTHORITATIVE_SEVERITY_PROVIDERS
                or provider.get("id") in _AUTHORITATIVE_SEVERITY_PROVIDERS
                or (isinstance(dim, Mapping) and dim.get("scale") in _AUTHORITATIVE_SEVERITY_PROVIDERS)
            ):
                continue
            sa = entry.get("severity_assessment")
            if isinstance(sa, Mapping):
                flr = _clean_severity(sa.get("severity_floor"))
                if flr is not None:
                    auth_floors.append(flr)
        if auth_floors and len(set(auth_floors)) == 1 and auth_floors[0] in {"critical", "high"}:
            return auth_floors[0]
    composed = _clean_severity(finding.get("composed_severity"))
    if composed in {"critical", "high"}:
        return composed
    lead_max = _lead_severities_max(finding)
    if lead_max in {"critical", "high"}:
        return lead_max
    for key in ("severity_floor", "technical_severity", "severity", "standalone_severity"):
        direct_fb = _clean_severity(finding.get(key))
        if direct_fb in {"critical", "high"}:
            return direct_fb
    return None


def findings_that_go_on(run_root: Path, packages: Iterable[Mapping[str, Any]], *,
                        promoted: Any = None) -> list[Mapping[str, Any]]:
    """The confirmed and supported findings of the filtered issue stream, one per claim, confirmed ones first."""
    packages = sorted((item for item in packages if item["state"] in _PLANNED_STATES),
                      key=lambda item: (item["state"] != "confirmed", item["finding_package_id"]))
    if not packages:
        return []
    root = Path(run_root).resolve()
    work = filtered_by_id(root, states=_PLANNED_STATES)
    club = getattr(promoted, "findings", None) or {}
    kept: dict[str, Mapping[str, Any]] = {}
    for item in packages:
        issue = work.get(item["claim_id"])
        if issue is None or item["claim_id"] in kept:
            continue
        if issue.gate == GATE_NOT_IN_THIS_RUN and item["state"] == "supported":
            # A review finished before the gate existed planned its supported findings by this severity rule.
            fields = _severity_fields(root, item, club.get(item["finding_package_id"]))
            if _admitted_supported_severity({**item, **fields}) is None:
                continue
        kept[item["claim_id"]] = item
    return list(kept.values())


def _supported_sort_key(finding: Mapping[str, Any]) -> tuple[Any, ...]:
    severity = _admitted_supported_severity(finding)
    key = finding_risk_sort_key(finding)
    return (2, *key) if severity is None else (0 if severity == "critical" else 1, *key[1:])


def confirmed_findings(run_root: Path, review: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    """The planning work list: confirmed before supported, each ordered by risk."""
    partition = review["partition"]
    confirmed = set(partition["confirmed"])
    confirmed_items = [item for item in review["packages"] if item["finding_package_id"] in confirmed]
    if len(confirmed_items) != len(confirmed) or any(item["state"] != "confirmed" for item in confirmed_items):
        raise IntegrityError("remediation intake is not exactly the verified confirmed partition")
    supported = set(partition.get("supported") or ())
    if confirmed & supported:
        raise IntegrityError("remediation intake partitions overlap between confirmed and supported")
    supported_items = [item for item in review["packages"] if item["finding_package_id"] in supported]
    if len(supported_items) != len(supported) or any(item["state"] != "supported" for item in supported_items):
        raise IntegrityError("remediation intake is not consistent with the verified supported partition")
    work = findings_that_go_on(run_root, [*confirmed_items, *supported_items])
    return [*rank_findings_risk_first([item for item in work if item["state"] == "confirmed"]),
            *sorted((item for item in work if item["state"] == "supported"), key=_supported_sort_key)]


def binding(finding: Mapping[str, Any]) -> dict[str, str]:
    return FindingBinding(finding["claim_id"], finding["finding_package_id"], finding["sha256"]).as_dict()


def evidence_relations(run_root: Path, review: Mapping[str, Any], finding: Mapping[str, Any]) -> list[dict[str, Any]]:
    projection = read_bound_json(run_root, review["inputs"]["projection"])
    wanted = set(finding["direct_evidence"])
    claim_id = str(finding["claim_id"])
    raw_rows = projection["relations"].get(claim_id)
    if not raw_rows:
        promoted_map = review.get("_promoted_club_relations")
        if isinstance(promoted_map, Mapping) and claim_id in promoted_map:
            raw_rows = promoted_map[claim_id]
        else:
            from appsec_review.jobs.job_inference_security_review.independent_club_bridge import (
                load_promoted_club_findings,
            )
            raw_rows = load_promoted_club_findings(run_root).relations_by_claim.get(claim_id, ())
            if not raw_rows:
                raw_rows = _load_club_report_relations(run_root, {claim_id}).get(claim_id, ())
    rows = [row for row in (raw_rows or ()) if row["relation_id"] in wanted]
    if {row["relation_id"] for row in rows} != wanted:
        raise IntegrityError("confirmed finding evidence is absent from the accepted projection")
    return rows


def retrieval_core(run_root: Path, review: Mapping[str, Any], limits: Any = None) -> Any:
    from appsec_review.jobs.accepted_review import read_job_outputs
    outputs = read_job_outputs(run_root, review["inputs"]["job_handoff"])
    scope = read_bound_json(run_root, outputs["scope.accept_manifest"]["artifact"])
    return open_worker_core(
        run_root, opener=f"{source_context_core.__module__}:{source_context_core.__name__}",
        manifest={"path": scope["manifest_path"], "sha256": scope["manifest_sha256"]}, limits=limits)


def optional_builds(run_root: Path) -> AcceptedBuilds:
    """Planning's optional build is usable only through its typed, admitted input."""
    from appsec_review.jobs.job_language_build import load_accepted_language_build

    def loader(root: Path) -> Mapping[str, Any]:
        return load_accepted_language_build(root, required=False)

    return AcceptedBuilds(run_root, loader=loader)


class SourceReader:
    """Only indexed, evidence-related paths are readable; never reads a user target checkout."""

    def __init__(self, builds: AcceptedBuilds, core: Any, relations: list[dict[str, Any]],
                 bounds: RemediationBounds | None = None) -> None:
        self.builds, self.core, self.relations = builds, core, relations
        self.bounds = bounds if bounds is not None else RemediationBounds()
        self.files: dict[str, dict[str, Any]] = {}
        self.gaps: list[str] = []
        self.total_bytes = 0

    def resolve(self) -> None:
        from appsec_review.jobs.job_poc_generation.inputs import find_identity
        for relation in self.relations[:self.bounds.max_list_items]:
            found_row, _ = find_identity(self.core, relation["entity_id"])
            if found_row is None and hasattr(self.core, "find"):
                res = self.core.find(identity=relation["entity_id"], limit=1)
                rlist = res.get("results") or ()
                found_row = rlist[0] if rlist else None
            if not isinstance(found_row, Mapping) or not isinstance(found_row.get("location"), Mapping):
                self.gaps.append(f"source_location_unavailable:{relation['relation_id']}")
                continue
            location = found_row["location"]
            name = location.get("path")
            if not isinstance(name, str) or not name or name in self.files:
                continue
            if len(self.files) >= self.bounds.max_source_files:
                self.gaps.append("source_file_bound_reached")
                break
            located = self.builds.locate(name)
            ws_target: Any = located.unit
            if ws_target is None and hasattr(self.builds, "locate_workspace_file"):
                ws_target = self.builds.locate_workspace_file(name)
            if ws_target is None:
                self.gaps.append(f"run_owned_source_unavailable:{name}:{located.code}")
                continue
            digest = ws_target.workspace_manifest.get(name)
            loc_sha = location.get("file_sha256")
            if loc_sha and digest != loc_sha:
                raise IntegrityError(f"accepted index and build baseline disagree: {name}")
            try:
                relative_path(name)
            except PatchError:
                self.gaps.append(f"source_path_unsupported:{name}")
                continue
            path = safe_file(ws_target.workspace, name)
            if path.stat().st_size > min(self.bounds.max_file_bytes, self.bounds.max_source_bytes):
                self.gaps.append(f"source_byte_bound_reached:{name}")
                continue
            data = path.read_bytes()
            if hashlib.sha256(data).hexdigest() != digest:
                raise IntegrityError(f"accepted source bytes changed: {name}")
            if self.total_bytes + len(data) > self.bounds.max_source_bytes:
                self.gaps.append("source_byte_bound_reached")
                break
            try:
                text = data.decode("utf-8")
            except UnicodeDecodeError:
                self.gaps.append(f"source_encoding_unsupported:{name}")
                continue
            self.total_bytes += len(data)
            self.files[name] = {"path": name, "sha256": digest, "text": text,
                                "entity_id": relation["entity_id"], "relation_id": relation["relation_id"],
                                "build": ws_target.identity()}
        if len(self.relations) > self.bounds.max_list_items:
            self.gaps.append("evidence_relation_bound_reached")
        self.gaps = list(dict.fromkeys(self.gaps))

    def retrieve(self, request: Mapping[str, Any]) -> dict[str, Any]:
        if set(request) != {"path", "start_line", "end_line"}:
            raise ValueError("retrieve requires exactly path, start_line and end_line")
        name, start, end = request["path"], request["start_line"], request["end_line"]
        if (not isinstance(name, str) or name not in self.files or type(start) is not int
                or type(end) is not int or start < 1 or end < start
                or end - start >= self.bounds.max_window_lines):
            raise ValueError(
                f"retrieve must name an admitted source file and at most {self.bounds.max_window_lines} lines")
        row = self.files[name]
        return {"path": name, "sha256": row["sha256"], "start_line": start,
                "lines": row["text"].splitlines()[start - 1:end]}


CoreFactory = Callable[[Path, Mapping[str, Any]], Any]


def _guard_text(guard: Any) -> str:
    if isinstance(guard, str):
        raw = " ".join(guard.split())
    elif isinstance(guard, Mapping):
        cand = (
            guard.get("summary")
            or guard.get("display")
            or guard.get("instruction")
            or guard.get("asm")
            or guard.get("condition")
            or guard.get("text")
        )
        if isinstance(cand, str) and cand.strip():
            raw = " ".join(cand.split())
        elif isinstance(guard.get("mnemonic"), str) and guard["mnemonic"].strip():
            ops = guard.get("operands")
            op_str = (
                ", ".join(str(x).strip() for x in ops if str(x).strip())
                if isinstance(ops, Sequence) and not isinstance(ops, (str, bytes, bytearray))
                else str(ops or "").strip()
            )
            raw = f"{guard['mnemonic'].strip()} {op_str}".strip()
        else:
            raw = ""
    else:
        raw = ""
    return " ".join(redact_source_line(raw).split())[:160] if raw else ""


def _compiled_binary_facts(reader: SourceReader, *, core: Any = None) -> list[dict[str, Any]]:
    from appsec_review.jobs.job_poc_generation.inputs import core_find

    effective_core = core if core is not None else getattr(reader, "core", None)
    raw_indexes = getattr(effective_core, "indexes", None)
    if (
        effective_core is None
        or not callable(getattr(effective_core, "find", None))
        or not isinstance(raw_indexes, (Mapping, set, frozenset, list, tuple))
        or "build_security" not in raw_indexes
    ):
        return []
    compiled_paths = [
        src_path for src_path in reader.files
        if PurePosixPath(src_path).suffix.lower() in _COMPILED_SOURCE_SUFFIXES
    ]
    if not compiled_paths:
        return []
    facts: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    with retrieval_caller(job_id="job_remediation_planning", caller_kind="compiled_binary_facts", if_unset=True):
        for src_path in compiled_paths:
            try:
                resp = core_find(
                    effective_core,
                    kind="binary_function",
                    path=src_path,
                    indexes=("build_security",),
                    limit=_MAX_COMPILED_BINARY_FACTS,
                )
            except (RetrievalGap, LookupError, ValueError, PermissionError, TypeError, OSError):
                continue
            for row in resp.get("results") or ():
                if not isinstance(row, Mapping):
                    continue
                ident = str(row.get("identity") or "")
                if ident.startswith("asr:tool_observation:") or row.get("kind") not in (None, "binary_function"):
                    continue
                payload = row.get("payload")
                if not isinstance(payload, Mapping) or payload.get("producer") != _PEELF_DISSECTION_PRODUCER:
                    continue
                dedup_key = ident or f"{src_path}:{payload.get('function')}:{payload.get('va')}:{row.get('name')}"
                if dedup_key in seen_ids:
                    continue
                seen_ids.add(dedup_key)
                raw_fn = str(payload.get("demangled_name") or payload.get("function") or row.get("name") or "unknown").strip()
                fn_name = redact_source_line(raw_fn, assignments=False).strip() or "unknown"
                frame_raw = payload.get("stack_frame_bytes")
                frame_bytes = int(frame_raw) if isinstance(frame_raw, int) and not isinstance(frame_raw, bool) else None
                canary_raw = payload.get("has_stack_canary")
                has_canary = canary_raw if isinstance(canary_raw, bool) else None
                buffers: list[dict[str, Any]] = []
                raw_buffers = payload.get("local_buffers")
                if isinstance(raw_buffers, Sequence) and not isinstance(raw_buffers, (str, bytes, bytearray)):
                    for buf in raw_buffers[:_MAX_LOCAL_BUFFERS]:
                        if isinstance(buf, Mapping):
                            b_entry: dict[str, Any] = {
                                "name": redact_source_line(str(buf.get("name") or "local").strip(), assignments=False),
                            }
                            btype = redact_source_line(str(buf.get("type") or "").strip(), assignments=False)
                            if btype:
                                b_entry["type"] = btype
                            bsize = buf.get("size_bytes")
                            if isinstance(bsize, int) and not isinstance(bsize, bool):
                                b_entry["size_bytes"] = int(bsize)
                            foff = buf.get("frame_offset")
                            if isinstance(foff, int) and not isinstance(foff, bool):
                                b_entry["frame_offset"] = int(foff)
                            buffers.append(b_entry)
                        elif isinstance(buf, str) and buf.strip():
                            buffers.append({"name": redact_source_line(buf.strip(), assignments=False)})
                guards: list[str] = []
                raw_guards = payload.get("dominating_guards")
                if isinstance(raw_guards, Sequence) and not isinstance(raw_guards, (str, bytes, bytearray)):
                    for guard in raw_guards[:_MAX_DOMINATING_GUARDS]:
                        gtext = _guard_text(guard)
                        if gtext:
                            guards.append(gtext)
                loc = row.get("location") if isinstance(row.get("location"), Mapping) else {}
                entry: dict[str, Any] = {
                    "function": fn_name,
                    "path": str(loc.get("path") or payload.get("source_file") or src_path),
                    "stack_frame_bytes": frame_bytes,
                    "has_stack_canary": has_canary,
                    "local_buffers": buffers,
                    "dominating_guards": guards if guards or compiled_function_has_no_guard(payload) else None,
                }
                if ident:
                    entry["ref"] = ident
                facts.append(entry)
                if len(facts) >= _MAX_COMPILED_BINARY_FACTS:
                    return facts
    return facts


def writer_task(finding: Mapping[str, Any], relations: list[dict[str, Any]],
                reader: SourceReader, *, core: Any = None) -> dict[str, Any]:
    """The production writer input, shared with bounded offline competence experiments."""
    from .contracts import ANSWER_FIELDS

    relation_cap = min(reader.bounds.max_list_items, reader.bounds.max_id_items)
    bounded_relations = relations[:relation_cap]
    gaps = list(reader.gaps)
    if len(relations) > len(bounded_relations) and "evidence_relation_bound_reached" not in gaps:
        gaps.append("evidence_relation_bound_reached")
    compiled_facts = _compiled_binary_facts(reader, core=core)
    task_doc: dict[str, Any] = {"kind": "remediation_proposal", "finding": binding(finding), "title": finding["title"],
            "accepted_evidence": bounded_relations, "source_files": list(reader.files.values()),
            "source_gaps": gaps,
            "bounds": {
                "max_list_items": reader.bounds.max_list_items,
                "max_text_chars": reader.bounds.max_text_chars,
                "max_patch_files": reader.bounds.max_patch_files,
                "max_patch_bytes": reader.bounds.max_patch_bytes,
                "max_edits": reader.bounds.max_edits,
                "max_file_bytes": reader.bounds.max_file_bytes,
            },
            "answer_fields": sorted(ANSWER_FIELDS),
            "answer_shape": {
                "status": "proposal_generated | manual_design_required | insufficient_evidence",
                "reason": "<bounded explanation (<= bounds.max_text_chars)>",
                "violated_invariant": "<current violated security requirement (<= bounds.max_text_chars)>",
                "corrected_invariant": "<intended safety requirement (<= bounds.max_text_chars)>",
                "evidence_ids": ["<1..bounds.max_list_items supplied relation_id values>"],
                "patch": "<exact patch object, or null for non-proposal outcomes>",
                **{key: ["<0..bounds.max_list_items bounded assessments>"] for key in (
                    "compatibility_effects", "affected_interfaces", "residual_risks",
                    "deployment_prerequisites", "validation_checks", "scope_limitations")},
                "regression_spec": {
                    "fixtures": ["<1..bounds.max_list_items synthetic fixtures>"],
                    "assertions": ["<1..bounds.max_list_items safety assertions>"],
                    "positive_cases": ["<1..bounds.max_list_items valid inputs>"],
                    "negative_cases": ["<1..bounds.max_list_items rejected inputs>"],
                    "before": "<baseline expected behavior (<= bounds.max_text_chars)>",
                    "after": "<corrected behavior (<= bounds.max_text_chars)>",
                    "safety_assertion": "<non-faulting, separately derived specification (<= bounds.max_text_chars)>"}},
            "patch_format": {"schema": "appsec-review/remediation-exact-patch/1",
              "files": [{"path": "<admitted path>", "before_sha256": "<original hash or null>",
                         "absence_proof": False, "edits": [
                             {"start": 0, "end": 0, "old": "", "new": "<replacement>"}]}]},
            "regression_spec_fields": ["fixtures", "assertions", "positive_cases", "negative_cases",
                                       "before", "after", "safety_assertion"]}
    if compiled_facts:
        task_doc["compiled_binary_facts"] = compiled_facts
    return task_doc
