"""Confirmed-only accepted intake and bounded index-to-run-workspace source resolution."""
from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any, Callable, Mapping

from appsec_review.config.remediation import RemediationBounds
from appsec_review.jobs.bound_artifacts import read_bound_json
from appsec_review.jobs.completion_contracts import FindingBinding
from appsec_review.jobs.job_inference_security_review.schemas import SCHEMA_DIRECTORY, SchemaSet
from appsec_review.jobs.job_poc_generation.buildctx import AcceptedBuilds
from appsec_review.jobs.job_remediation_planning.prioritization import rank_findings_risk_first
from appsec_review.review.models import IntegrityError
from .patches import safe_file


def load_review(run_root: Path, repository_root: Path, bounds: RemediationBounds) -> dict[str, Any]:
    from appsec_review.jobs.accepted_review import load_accepted_review
    verified = load_accepted_review(run_root, SchemaSet(repository_root / SCHEMA_DIRECTORY),
                                    max_packages=bounds.max_packages).document
    if verified["run_id"] != run_root.name:
        raise IntegrityError("remediation review run identity mismatch")
    return verified


def confirmed_findings(review: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    confirmed = set(review["partition"]["confirmed"])
    findings = [item for item in review["packages"] if item["finding_package_id"] in confirmed]
    if len(findings) != len(confirmed) or any(item["state"] != "confirmed" for item in findings):
        raise IntegrityError("remediation intake is not exactly the verified confirmed partition")
    return rank_findings_risk_first(findings)


def binding(finding: Mapping[str, Any]) -> dict[str, str]:
    return FindingBinding(finding["claim_id"], finding["finding_package_id"], finding["sha256"]).as_dict()


def evidence_relations(run_root: Path, review: Mapping[str, Any], finding: Mapping[str, Any]) -> list[dict[str, Any]]:
    projection = read_bound_json(run_root, review["inputs"]["projection"])
    wanted = set(finding["direct_evidence"])
    rows = [row for row in projection["relations"].get(finding["claim_id"], ())
            if row["relation_id"] in wanted]
    if {row["relation_id"] for row in rows} != wanted:
        raise IntegrityError("confirmed finding evidence is absent from the accepted projection")
    return rows


def retrieval_core(run_root: Path, review: Mapping[str, Any]) -> Any:
    from appsec_review.jobs.accepted_review import open_source_context_core, read_job_outputs
    outputs = read_job_outputs(run_root, review["inputs"]["job_handoff"])
    scope = read_bound_json(run_root, outputs["scope.accept_manifest"]["artifact"])
    return open_source_context_core(run_root, {"path": scope["manifest_path"], "sha256": scope["manifest_sha256"]})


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


def writer_task(finding: Mapping[str, Any], relations: list[dict[str, Any]],
                reader: SourceReader) -> dict[str, Any]:
    """The production writer input, shared with bounded offline competence experiments."""
    from .contracts import ANSWER_FIELDS

    relation_cap = min(reader.bounds.max_list_items, reader.bounds.max_id_items)
    bounded_relations = relations[:relation_cap]
    gaps = list(reader.gaps)
    if len(relations) > len(bounded_relations) and "evidence_relation_bound_reached" not in gaps:
        gaps.append("evidence_relation_bound_reached")
    return {"kind": "remediation_proposal", "finding": binding(finding), "title": finding["title"],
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
