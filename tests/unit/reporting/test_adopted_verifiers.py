"""The issue trackers ask for as many verifiers as the configuration of the review attempt they show."""
from __future__ import annotations

from dataclasses import replace
import hashlib
import json
from pathlib import Path
from types import SimpleNamespace

from appsec_review.config import load_config
from appsec_review.reporting import _tracker_common
from appsec_review.reporting.live_issue_trackers import STATUS_REAL_ISSUE, STATUS_UNDETERMINED
from appsec_review.runtime import JobRunner
from appsec_review.runtime.configuration import persist_configuration_revision


def test_a_second_verifier_that_a_restart_added_is_waited_for(tmp_path: Path) -> None:
    config = load_config(Path(__file__).resolve().parents[3] / "appsec-review.toml")
    document = json.loads(config.resolved_json)
    verification = document["jobs"]["job_inference_security_review"]["settings"]["verification"]
    assert "independent_verifiers" not in verification
    verification["independent_verifiers"] = ["verifier", "verifier_second"]
    resolved = json.dumps(document).encode()
    changed = replace(config, resolved_json=resolved, resolved_sha256=hashlib.sha256(resolved).hexdigest())
    run_root = tmp_path / "runs/2099-01-01-0001"
    JobRunner(config, oom_guard=False)._bind_configuration(run_root)
    persist_configuration_revision(changed, run_root)
    attempt = run_root / "jobs/job_inference_security_review/default/attempt_0001"
    cell = attempt / "cells/cell-1/attempt-1.json"
    cell.parent.mkdir(parents=True)
    cell.write_text(json.dumps({
        "status": "succeeded", "model": "model-0", "compact_result": {"disposition": "confirmed"},
        "result": {"schema": "appsec-review/verifier-result/1", "claim_id": "claim-1"}}))

    def decision() -> tuple[str, str | None]:
        found = _tracker_common.DownstreamDecisionSnapshot("review")
        reference = SimpleNamespace(attempt_dir=attempt, out_dir=attempt / "out")
        _tracker_common._collect_inflight_isr_cells(run_root, reference, found)
        return found.claims["claim-1"].status, found.claims["claim-1"].verifier_stance

    claim = attempt / "claim.json"
    one, two = (STATUS_REAL_ISSUE, "confirmed"), (STATUS_UNDETERMINED, "verifiers: confirmed / no answer")
    assert decision() == one, "an attempt without a claim uses the original configuration"
    claim.write_text(json.dumps({"resolved_config_sha256": config.resolved_sha256}))
    assert decision() == one, "the attempt ran before the restart that adopted the second verifier"
    claim.write_text(json.dumps({"resolved_config_sha256": changed.resolved_sha256}))
    assert decision() == two
    stored = run_root / "data/configuration/revisions" / changed.resolved_sha256 / "resolved.json"
    stored.chmod(0o644)
    stored.write_bytes(resolved + b" ")
    assert decision() == one, "a damaged revision isn't used"
