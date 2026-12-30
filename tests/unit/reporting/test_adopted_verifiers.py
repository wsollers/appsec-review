"""The issue trackers ask for as many verifiers as the configuration of the review attempt they show."""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, replace
import hashlib
import json
from pathlib import Path
import shutil

import pytest

from appsec_review.config import load_config
from appsec_review.reporting import _tracker_common
from appsec_review.reporting.live_issue_trackers import STATUS_REAL_ISSUE, STATUS_UNDETERMINED
from appsec_review.runtime import JobRunner
from appsec_review.runtime.configuration import persist_configuration_revision
from appsec_review.storage import validation

UNKNOWN = "number of required verifiers unknown: the attempt's configuration can't be verified"
ONE = (STATUS_REAL_ISSUE, "confirmed")
TWO = (STATUS_UNDETERMINED, "verifiers: confirmed / no answer")


@dataclass(frozen=True)
class Run:
    root: Path
    original: str
    adopted: str

    def attempt(self, number: int = 1) -> Path:
        return self.root / f"jobs/job_inference_security_review/default/attempt_{number:04d}"

    @property
    def revision(self) -> Path:
        return self.root / "data/configuration/revisions" / self.adopted

    def claim(self, sha256: str | None, number: int = 1) -> None:
        (self.attempt(number) / "claim.json").write_text(json.dumps({"resolved_config_sha256": sha256}))

    def answer(self, disposition: str, *, cell: int = 1, number: int = 1, model: str | None = None) -> None:
        path = self.attempt(number) / f"cells/cell-{cell}/attempt-1.json"
        path.parent.mkdir(parents=True)
        path.write_text(json.dumps({
            "status": "succeeded", "model": model or f"model-{cell}", "compact_result": {"disposition": disposition},
            "result": {"schema": "appsec-review/verifier-result/1", "claim_id": "claim-1"}}))

    def decision(self) -> tuple[str, str | None]:
        found = _tracker_common.collect_downstream_decisions(self.root, include_inflight=True).claims["claim-1"]
        return found.status, found.verifier_stance


def _run(tmp_path: Path, *, adopt: bool = True) -> Run:
    """A run that asks for one verifier; the stored revision asks for two."""
    config = load_config(Path(__file__).resolve().parents[3] / "appsec-review.toml")
    document = json.loads(config.resolved_json)
    verification = document["jobs"]["job_inference_security_review"]["settings"]["verification"]
    assert "independent_verifiers" not in verification
    verification["independent_verifiers"] = ["verifier", "verifier_second"]
    resolved = json.dumps(document).encode()
    changed = replace(config, resolved_json=resolved, resolved_sha256=hashlib.sha256(resolved).hexdigest())
    run_root = tmp_path / "runs/2099-01-01-0001"
    JobRunner(config, oom_guard=False)._bind_configuration(run_root)
    if adopt:
        persist_configuration_revision(changed, run_root)
    return Run(run_root, config.resolved_sha256, changed.resolved_sha256)


def test_a_second_verifier_that_a_restart_added_is_waited_for(tmp_path: Path) -> None:
    run = _run(tmp_path)
    run.answer("confirmed")
    run.claim(run.original)
    assert run.decision() == ONE, "the attempt ran before the restart that adopted the second verifier"
    run.claim(run.adopted)
    assert run.decision() == TWO


def test_the_running_attempt_decides_and_not_the_failed_one_before_it(tmp_path: Path) -> None:
    run = _run(tmp_path)
    run.answer("confirmed", number=1)
    run.claim(run.original, number=1)
    (run.attempt(1) / "status.json").write_text(json.dumps({"terminal_status": "FAILED"}))
    assert run.decision() == ONE
    run.answer("confirmed", number=2)
    run.claim(run.adopted, number=2)
    assert run.decision() == TWO


@pytest.mark.parametrize("text", [
    None, "{", "[]", "{}", '{"resolved_config_sha256": null}', '{"resolved_config_sha256": ""}',
    '{"resolved_config_sha256": "abc"}',
], ids=["missing", "damaged", "not-an-object", "no-hash", "null", "empty", "malformed"])
def test_a_claim_that_names_no_configuration_decides_nothing(tmp_path: Path, text: str | None) -> None:
    run = _run(tmp_path)
    run.answer("confirmed")
    if text is not None:
        (run.attempt() / "claim.json").write_text(text)
    assert run.decision() == (STATUS_UNDETERMINED, f"confirmed; {UNKNOWN}")


def _other_changes(content: bytes) -> bytes:
    return json.dumps({**json.loads(content), "operational_changes": []}).encode()


@pytest.mark.parametrize(("name", "damage"), [
    ("manifest.json", None), ("manifest.json", _other_changes), ("resolved.json", lambda content: content + b" "),
], ids=["no-manifest", "other-changes", "damaged"])
def test_a_revision_that_cannot_be_verified_decides_nothing(
        tmp_path: Path, name: str, damage: Callable[[bytes], bytes] | None) -> None:
    run = _run(tmp_path)
    run.answer("confirmed")
    run.claim(run.adopted)
    assert run.decision() == TWO
    stored = run.revision / name
    content = stored.read_bytes()
    stored.unlink()
    if damage is not None:
        stored.write_bytes(damage(content))
    assert run.decision() == (STATUS_UNDETERMINED, f"confirmed; {UNKNOWN}")


def test_an_unknown_count_keeps_both_answers_and_refutes_nothing(tmp_path: Path) -> None:
    run = _run(tmp_path)
    run.answer("contradicted", cell=1)
    assert run.decision() == (STATUS_UNDETERMINED, f"contradicted; {UNKNOWN}")
    run.answer("confirmed", cell=2)
    assert run.decision() == (STATUS_UNDETERMINED, f"verifiers: contradicted / confirmed; {UNKNOWN}")
    run.answer("refuted", cell=3, model="model-1")
    assert run.decision() == (STATUS_UNDETERMINED, f"verifiers: contradicted / confirmed / refuted; {UNKNOWN}")


def test_a_claim_that_names_a_deleted_revision_decides_nothing(tmp_path: Path) -> None:
    run = _run(tmp_path)
    run.answer("contradicted", cell=1)
    run.claim(run.adopted)
    shutil.rmtree(run.revision.parent)
    assert run.decision() == (STATUS_UNDETERMINED, f"contradicted; {UNKNOWN}")
    run.answer("confirmed", cell=2)
    assert run.decision() == (STATUS_UNDETERMINED, f"verifiers: contradicted / confirmed; {UNKNOWN}")


def test_a_claim_that_the_review_has_decided_is_not_called_unknown(tmp_path: Path) -> None:
    run = _run(tmp_path)
    run.answer("confirmed")
    assert run.decision() == (STATUS_UNDETERMINED, f"confirmed; {UNKNOWN}")
    decided = run.attempt() / "out/review_decisions/adjudications.json"
    decided.parent.mkdir(parents=True)
    decided.write_text(json.dumps({"adjudications": [{"claim_id": "claim-1", "state": "confirmed"}]}))
    assert run.decision() == ONE
    decided.write_text(json.dumps({"adjudications": [{"claim_id": "claim-1", "state": "insufficient_evidence"}]}))
    assert run.decision() == (STATUS_UNDETERMINED, f"confirmed; {UNKNOWN}")


def test_a_run_without_revisions_uses_its_original_configuration(tmp_path: Path) -> None:
    run = _run(tmp_path, adopt=False)
    run.answer("contradicted", cell=1)
    run.answer("confirmed", cell=2)
    assert run.decision() == ONE, "one verifier: its last answer counts"
    run.claim(run.original)
    assert run.decision() == ONE


def test_the_count_is_read_without_the_validation_snapshot_of_the_run(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    run = _run(tmp_path)
    run.answer("confirmed")
    run.claim(run.adopted)

    def loaded(_root: Path) -> None:
        raise AssertionError("the validation snapshot of the run was loaded")

    monkeypatch.setattr(validation, "resolve_run_validation_snapshot_copy", loaded)
    assert run.decision() == TWO
    with validation.validation_scope(run.root, use_run_snapshot=False) as active:
        assert run.decision() == TWO
        assert validation.current_validation(run.root) is active
