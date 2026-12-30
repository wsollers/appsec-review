"""An attempt claim that cannot be read never reads as a claim without upstream identities."""
from __future__ import annotations

from importlib import import_module
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from appsec_review.config import JobConfig
from appsec_review.observability import EventLog
from appsec_review.review.models import IntegrityError
from appsec_review.runtime.job import JobContext, claimed_upstream_handoffs

PIN = {"job_up": "a" * 64}
UNREADABLE = {
    "torn": ('{"upstream_handoffs": {"job_up"', "attempt claim is unreadable"),
    "not-text": (b"\xff\xfe\x00", "attempt claim is unreadable"),
    "not-a-mapping": ("[]", "attempt claim is not a mapping"),
    "pins-not-a-mapping": ('{"upstream_handoffs": ["job_up"]}', "does not name its upstream jobs"),
    "attempts-not-a-mapping": ('{"upstream_attempts": ["job_up"]}', "does not name its upstream jobs"),
}


def _context(root: Path, claim: str | bytes | None) -> JobContext:
    attempt = root / "jobs" / "job_down" / "default" / "attempt_0001"
    attempt.mkdir(parents=True)
    if claim is not None:
        (attempt / "claim.json").write_bytes(claim if isinstance(claim, bytes) else claim.encode())
    return JobContext(
        root.name, attempt.name, "unit-test", root, root, attempt, root / "metadata", {},
        JobConfig("job_down", "down", 1, None, {}, {}), EventLog(attempt / "events.jsonl"))


def test_an_intact_claim_gives_its_pins(tmp_path: Path) -> None:
    context = _context(tmp_path, json.dumps({"upstream_handoffs": PIN}))
    assert dict(context.upstream_handoffs) == PIN
    assert dict(claimed_upstream_handoffs(context)) == PIN


@pytest.mark.parametrize(("claim", "refusal"), UNREADABLE.values(), ids=UNREADABLE)
def test_an_unreadable_claim_is_refused(tmp_path: Path, claim: str | bytes, refusal: str) -> None:
    context = _context(tmp_path, claim)
    with pytest.raises(IntegrityError, match=refusal):
        context.upstream_handoffs
    with pytest.raises(IntegrityError, match=refusal):
        claimed_upstream_handoffs(context)


def test_a_missing_claim_is_only_accepted_where_no_identity_check_depends_on_it(tmp_path: Path) -> None:
    context = _context(tmp_path, None)
    assert dict(context.upstream_handoffs) == {}
    with pytest.raises(IntegrityError, match="job_down has no attempt claim"):
        claimed_upstream_handoffs(context)


@pytest.mark.parametrize("claim", [None, "{", "[]"], ids=["missing", "torn", "not-a-mapping"])
@pytest.mark.parametrize("job_id", [
    "job_final_report_publication", "job_poc_generation", "job_threat_model_report"])
def test_a_publishing_job_does_not_load_its_inputs_without_a_readable_claim(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, job_id: str, claim: str | None,
) -> None:
    module = import_module(f"appsec_review.jobs.{job_id}.job")
    if job_id == "job_final_report_publication":
        monkeypatch.setattr(module, "SchemaSet", lambda _path: None)
    if job_id == "job_poc_generation":
        monkeypatch.setattr(module, "_settings", lambda _unit: {})
        monkeypatch.setattr(module.review_inputs, "verify_inputs", lambda *_a, **_kw: SimpleNamespace())
    unit = SimpleNamespace(job=_context(tmp_path, claim))
    object.__setattr__(unit.job, "repository_root", Path(__file__).parents[3])
    with pytest.raises(IntegrityError, match="attempt claim"):
        module.build_job().units[0].handler(unit)
