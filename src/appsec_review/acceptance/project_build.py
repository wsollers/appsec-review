"""Content gate for the explicitly scoped case-094 project-build walk."""
from __future__ import annotations

import json
from pathlib import Path

from appsec_review.indexing.store import accepted_handoff
from appsec_review.jobs.artifact_kinds import binary_role
from appsec_review.jobs.artifacts import ANALYSIS_PLAN_DOCUMENTS, PROJECT_BUILD_DISPATCH
from appsec_review.jobs.job_project_build.enforcement import validate_enforcement
from appsec_review.jobs.job_project_build.job import SCHEMA
from appsec_review.runtime.artifacts import completed_instances
from appsec_review.storage import file_sha256
from appsec_review.storage.shared import safe_path


ROOT = "projects/native/case-094"


def _read(run_root, identity):
    path = safe_path(run_root, identity["path"])
    if not path.is_file() or file_sha256(path) != identity["sha256"]:
        raise ValueError("project-build content artifact identity changed")
    return path


def _find_json_artifact(attempt_dir: Path, artifact_name: str, filename: str | None = None) -> Path | None:
    out_dir = attempt_dir / "out" / artifact_name
    if not out_dir.is_dir():
        return None
    if filename is not None and (out_dir / filename).is_file():
        return out_dir / filename
    candidates = sorted(path for path in out_dir.glob("*.json") if path.is_file())
    return candidates[0] if len(candidates) == 1 else None


def _verify_upstream_plan(run_root: Path, attempt: Path, handoff: dict, accepted_plan) -> None:
    upstream_digests = handoff.get("upstream_handoff_sha256")
    if isinstance(upstream_digests, dict) and "job_target_analysis_plan" in upstream_digests:
        if accepted_plan.sha256 != upstream_digests["job_target_analysis_plan"]:
            raise ValueError("project-build planning input changed")
        return
    claim_path = attempt / "claim.json"
    if claim_path.is_file():
        claim = json.loads(claim_path.read_text(encoding="utf-8"))
        bound_plan = (claim.get("upstream_attempts") or {}).get("job_target_analysis_plan")
        if isinstance(bound_plan, dict):
            current_plan = {
                inst: att_dir.name
                for inst, att_dir, _status in completed_instances(run_root, "job_target_analysis_plan")
            }
            if current_plan and bound_plan != current_plan:
                raise ValueError("project-build planning input changed")


def project_build_content_problems(run_root: Path, attempt: Path | None) -> list[str]:
    if attempt is None:
        return ["project-build attempt is unavailable"]
    try:
        published = accepted_handoff(run_root, "job_project_build")
        if published is None:
            raise ValueError("accepted job_project_build handoff is unavailable")
        completed_build = completed_instances(run_root, "job_project_build")
        if completed_build:
            if not any(att_dir.resolve() == attempt.resolve() for _inst, att_dir, _st in completed_build):
                raise ValueError("project-build check does not name the accepted attempt")
        elif (run_root / published.path).parent.resolve() != attempt.resolve():
            raise ValueError("project-build check does not name the accepted attempt")
        handoff = published.handoff
        outputs = handoff.get("outputs") or {}
        accepted = accepted_handoff(run_root, "job_target_analysis_plan")
        if accepted is None:
            raise ValueError("accepted job_target_analysis_plan handoff is unavailable")
        _verify_upstream_plan(run_root, attempt, handoff, accepted)
        plan_outputs = accepted.handoff.get("outputs") or {}
        plan_identity = (
            (plan_outputs.get("plan_acceptance.publish_handoff") or {}).get("artifact")
            or (plan_outputs.get("plan_acceptance.validate_plan") or {}).get("artifact")
        )
        if isinstance(plan_identity, dict):
            plan = json.loads(_read(run_root, plan_identity).read_bytes())
        else:
            completed_plan = completed_instances(run_root, "job_target_analysis_plan")
            plan_file = (
                _find_json_artifact(completed_plan[0][1], ANALYSIS_PLAN_DOCUMENTS.name, "accepted-analysis-plan.json")
                if completed_plan else None
            )
            if plan_file is None:
                raise KeyError("plan_acceptance.publish_handoff")
            plan = json.loads(plan_file.read_bytes())
        actions = plan["build_topology"]["build_actions"]
        scoped = [action for action in actions if action.get("root") == ROOT
                  and action.get("family") == "native" and action.get("build_system") == "cmake"]
        if not scoped or any(action["root"] != ROOT for action in actions):
            return []
        build_identity = (outputs.get("acceptance.publish_handoff") or {}).get("artifact")
        if isinstance(build_identity, dict):
            document = json.loads(_read(run_root, build_identity).read_bytes())
        else:
            build_file = _find_json_artifact(attempt, PROJECT_BUILD_DISPATCH.name)
            if build_file is None:
                raise KeyError("acceptance.publish_handoff")
            document = json.loads(build_file.read_bytes())
        if document["schema"] != SCHEMA:
            raise ValueError("project-build content schema is unsupported")
        receipts = [receipt for receipt in document["probe_receipts"]
                    if receipt["build_unit_id"] == scoped[0]["build_unit_id"]]
        if len(receipts) != 1:
            return ["case-094 requires exactly one accepted native build receipt"]
        receipt = receipts[0]
        problems = []
        binaries = [item for item in receipt["artifacts"] if item.get("kind") == "executable"
                    and item.get("artifact_origin") == "build-output"
                    and item.get("workspace_path", "").startswith(ROOT + "/")]
        if not binaries or not any(binary_role(_read(run_root, item))[0] == "executable" for item in binaries):
            problems.append("case-094 binary is absent from accepted build artifacts")
        proofs = receipt.get("enforcement", [])
        if len(proofs) != 1:
            problems.append("case-094 requires exactly one native enforcement record")
        else:
            validate_enforcement(proofs[0], dispatch=receipt)
            if proofs[0]["status"] != "proven":
                problems.append("case-094 captured invocation enforcement is not proven")
        database = json.loads(_read(run_root, receipt["native_compile_database"]).read_bytes())
        declared = json.loads(_read(run_root, receipt["declared_compile_database"]).read_bytes())
        if not database["entries"] or not declared or any(
                not entry.get("capture_record_sha256") for entry in database["entries"]):
            problems.append("case-094 compile database is empty or lacks captured invocation evidence")
        return problems
    except (OSError, ValueError, KeyError, TypeError) as error:
        return [f"case-094 project-build content is unavailable: {error}"]
