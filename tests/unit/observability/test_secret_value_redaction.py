"""Focused unit regressions for high-confidence secret/token value redaction in events.py and recording.py."""

from __future__ import annotations

from dataclasses import asdict, replace
import hashlib
import json
from pathlib import Path

import pytest

from appsec_review.inference import ModelOutputError, ModelRequest, ModelResult, ProviderError, ReviewModelRequest
from appsec_review.inference import recording
from appsec_review.inference.execution import Execution
from appsec_review.inference.recording import (
    MODE_ENVIRONMENT,
    REPLAY_ENVIRONMENT,
    ModelReplayMiss,
    recorded,
    request_key,
    unit_scope,
)
from appsec_review.observability.events import EventLog, PipelineLog, redact_secret_text, redact_secret_values
from appsec_review.review.independence import VERIFIER_REQUEST_CHECK_SCHEMA, is_valid_verifier_request_check
from appsec_review.storage import canonical_json


def _secret_samples() -> list[tuple[str, str, str, str]]:
    """Return ``(case_id, input_text, leaked_substring, expected_marker)`` dynamically."""
    ghp = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4"
    gho = "gho_" + "Z9y8X7w6V5u4T3s2R1q0P9o8N7m6"
    ghu = "ghu_" + "Q1w2E3r4T5y6U7i8O9p0A1s2D3f4"
    ghs = "ghs_" + "L0k9J8h7G6f5D4s3A2p1O0i9U8y7"
    ghr = "ghr_" + "M1n2B3v4C5x6Z7a8S9d0F1g2H3j4"
    gh_pat = "github_pat_" + "11ABCDEFG0123456789_abcdefghijklmnop"
    sk_openai = "sk-" + "aBcDeFgHiJkLmNoPqRsTuVwXyZ012345"
    sk_proj = "sk-proj-" + "9876543210abcdef_GHIJKLMN-opqrstuv"
    sk_ant = "sk-ant-" + "api03-AbCdEfGhIjKlMnOpQrStUvWxYz01"
    aws_akia = "AKIA" + "IOSFODNN7EXAMPLE"
    aws_asia = "ASIA" + "QWER1234TYUI5678"
    bearer_tok = "SecretBearerTokenValue_9876543210/+=~"
    pem_header = "-----BEGIN " + "RSA PRIVATE KEY-----"
    pem_footer = "-----END " + "RSA PRIVATE KEY-----"
    pem_secret_body = "MIIEpAIBAAKCAQEA0123456789secretKeyMaterialBody=="
    pem_block = f"{pem_header}\n{pem_secret_body}\n{pem_footer}"
    jwt_seg1 = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"
    jwt_seg2 = "eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4ifQ"
    jwt_seg3 = "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5-"
    jwt_tok = f"{jwt_seg1}.{jwt_seg2}.{jwt_seg3}"
    userinfo_pw = "hunter2SecretPass!"

    return [
        ("ghp", f"Upstream failed with {ghp} during fetch", ghp, "[REDACTED]"),
        ("gho", f"OAuth token {gho} rejected", gho, "[REDACTED]"),
        ("ghu", f"User token {ghu} expired", ghu, "[REDACTED]"),
        ("ghs", f"Server token {ghs} invalid", ghs, "[REDACTED]"),
        ("ghr", f"Refresh token {ghr} revoked", ghr, "[REDACTED]"),
        ("github_pat", f"Fine-grained {gh_pat} denied", gh_pat, "[REDACTED]"),
        ("sk_openai", f"Provider error using {sk_openai}", sk_openai, "[REDACTED]"),
        ("sk_proj", f"Project key {sk_proj} quota exceeded", sk_proj, "[REDACTED]"),
        ("sk_ant", f"Header key {sk_ant} unauthorized", sk_ant, "[REDACTED]"),
        ("akia", f"AWS key {aws_akia} lacked permissions", aws_akia, "[REDACTED]"),
        ("asia", f"STS session {aws_asia} expired", aws_asia, "[REDACTED]"),
        ("bearer", f"HTTP 401 on Authorization: Bearer {bearer_tok}", bearer_tok, "Bearer [REDACTED]"),
        ("pem", f"Loaded key:\n{pem_block}\nend", pem_secret_body, "[REDACTED_PRIVATE_KEY]"),
        ("jwt", f"Rejected session {jwt_tok} on verify", jwt_seg3, "[REDACTED_JWT]"),
        (
            "url_userinfo",
            f"Clone failed for https://buildbot:{userinfo_pw}@git.internal.example/org/repo.git",
            userinfo_pw,
            "https://[REDACTED]@git.internal.example/org/repo.git",
        ),
        (
            "http_header",
            "Request header x-api-key: customSecretHeaderVal987654 failed",
            "customSecretHeaderVal987654",
            "[REDACTED]",
        ),
        (
            "cli_inline_flag",
            "Command: tool --api-key=cliFlagSecret987654321 --verbose",
            "cliFlagSecret987654321",
            "--api-key=[REDACTED]",
        ),
    ]


@pytest.mark.parametrize(
    ("case_id", "sample", "leaked", "expected_marker"),
    _secret_samples(),
    ids=[row[0] for row in _secret_samples()],
)
def test_pipeline_log_and_event_log_scrub_every_secret_under_innocent_keys(
    tmp_path: Path,
    case_id: str,
    sample: str,
    leaked: str,
    expected_marker: str,
) -> None:
    run_root = tmp_path / f"run-{case_id}"
    pipeline = PipelineLog(run_root)
    event_log_path = run_root / "attempt" / "events.jsonl"
    event_log = EventLog(event_log_path, pipeline=pipeline, base={"run_id": "r1", "job_id": "j1", "attempt_id": "a1"})

    nested_details = {
        "message": sample,
        "detail": sample,
        "stderr": sample,
        "nested": {"items": [sample, "--token", leaked, "--output", "out.json"]},
    }
    rec = pipeline.write("DIAGNOSTIC_NOTE", run_id="r1", message=sample, details=nested_details)
    event_log.write(
        "STEP_NOTE",
        unit_id="step.task",
        message=sample,
        detail=sample,
        stderr=sample,
        argv=["runner", "--password", leaked, "--format", "json"],
    )

    pipeline_raw = pipeline.path.read_text(encoding="utf-8")
    event_raw = event_log_path.read_text(encoding="utf-8")
    assert leaked not in pipeline_raw, f"{case_id}: secret leaked in pipeline.jsonl"
    assert leaked not in event_raw, f"{case_id}: secret leaked in events.jsonl"
    assert expected_marker in rec["message"]
    assert expected_marker in rec["details"]["message"]
    assert expected_marker in rec["details"]["detail"]
    assert expected_marker in rec["details"]["nested"]["items"][0]
    assert rec["details"]["nested"]["items"][2] == "[REDACTED]"

    local_event = json.loads(event_raw.splitlines()[0])
    assert expected_marker in local_event["message"]
    assert expected_marker in local_event["detail"]
    assert expected_marker in local_event["stderr"]
    assert local_event["argv"][2] == "[REDACTED]"


@pytest.mark.parametrize(
    ("case_id", "sample", "leaked", "expected_marker"),
    _secret_samples(),
    ids=[row[0] for row in _secret_samples()],
)
def test_recording_scrubs_every_secret_in_requests_errors_results_and_misses_while_replaying(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    case_id: str,
    sample: str,
    leaked: str,
    expected_marker: str,
) -> None:
    root = tmp_path / f"rec-{case_id}"
    (root / "targets" / "app").mkdir(parents=True)
    run_rec = root / "runs" / "recorded"
    run_rep = root / "runs" / "replayed"

    req = ModelRequest(
        schema="appsec-review/plan/1",
        persona="planner",
        role="build",
        guidance="plan safely",
        summary={
            "message": sample,
            "detail": sample,
            "stderr": sample,
            "nested": [{"info": sample, "argv": ["cli", "--token", leaked]}],
        },
        allowed_scanners=(),
        allowed_build_systems=("cmake",),
        allowed_components=(),
        allowed_paths=("src/main.cpp",),
        allowed_build_units=(),
        provider="copilot-sdk",
        model="claude-sonnet-5.5",
        reasoning="low",
        max_input_tokens=4000,
        max_output_tokens=1000,
    )

    calls = 0

    def flaky_live(_request: ModelRequest, *, timeout_seconds: int) -> ModelResult:
        nonlocal calls
        del timeout_seconds
        calls += 1
        if calls == 1:
            err = ProviderError(f"upstream failed: {sample}", retryable=True, code="upstream_error")
            err.add_note(f"stderr: {sample}")
            raise err
        return ModelResult(
            proposal={"schema": "appsec-review/plan/1", "detail": sample},
            input_tokens=12,
            output_tokens=6,
            raw_response=json.dumps({"schema": "appsec-review/plan/1", "detail": sample}),
        )

    monkeypatch.setenv(MODE_ENVIRONMENT, "record")
    with unit_scope(run_root=run_rec, job_id="job_target_analysis_plan", repository_root=root, target_root=root / "targets" / "app"):
        wrapped = recorded(flaky_live)
        with pytest.raises(ProviderError):
            wrapped(req, timeout_seconds=5)
        live_res = wrapped(req, timeout_seconds=5)
        assert live_res.input_tokens == 12

    rec_dir = run_rec / recording.RECORDINGS / "job_target_analysis_plan"
    rec_files = sorted(rec_dir.glob("*.json"))
    assert len(rec_files) == 2
    for rf in rec_files:
        disk_text = rf.read_text(encoding="utf-8")
        assert leaked not in disk_text, f"{case_id}: secret leaked in {rf.name}"
        doc = json.loads(disk_text)
        assert expected_marker in doc["request"]["summary"]["message"]
        assert expected_marker in doc["request"]["summary"]["detail"]
        assert expected_marker in doc["request"]["summary"]["stderr"]
        assert doc["request"]["summary"]["nested"][0]["argv"][2] == "[REDACTED]"

    err_doc = json.loads(rec_files[0].read_text(encoding="utf-8"))["error"]
    assert expected_marker in err_doc["message"]
    assert expected_marker in err_doc["notes"][0]

    ok_doc = json.loads(rec_files[1].read_text(encoding="utf-8"))["result"]
    assert expected_marker in ok_doc["proposal"]["detail"]
    assert expected_marker in ok_doc["raw_response"]

    # Also check ModelOutputError raw_response / rejected_output scrubbing
    schema_err = ModelOutputError(
        f"decode error: {sample}",
        raw_response=f"raw: {sample}",
        rejected_output=f"rejected: {sample}",
        failure_class="no_json_object",
    )
    env = recording._error_envelope(schema_err)
    assert leaked not in json.dumps(env)
    assert expected_marker in env["raw_response"]
    assert expected_marker in env["rejected_output"]

    # Replay round-trips cleanly and replay-miss diagnostics also scrub secrets
    monkeypatch.setenv(MODE_ENVIRONMENT, "replay")
    monkeypatch.setenv(REPLAY_ENVIRONMENT, str(run_rec / recording.RECORDINGS))
    with unit_scope(run_root=run_rep, job_id="job_target_analysis_plan", repository_root=root, target_root=root / "targets" / "app"):
        replayer = recorded(lambda *_a, **_kw: pytest.fail("replay must not call live provider"))
        with pytest.raises(ProviderError) as rep_err:
            replayer(req, timeout_seconds=5)
        assert leaked not in str(rep_err.value)
        rep_ok = replayer(req, timeout_seconds=5)
        assert leaked not in json.dumps(rep_ok.proposal)
        assert expected_marker in rep_ok.proposal["detail"]
        with pytest.raises(ModelReplayMiss):
            replayer(req, timeout_seconds=5)

    miss_files = list((run_rep / recording.RECORDINGS / "job_target_analysis_plan" / "misses").glob("*.json"))
    assert len(miss_files) == 1
    assert leaked not in miss_files[0].read_text(encoding="utf-8")


def test_zero_false_positives_on_sha256_uuids_paths_models_cwes_and_prose(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    benign_payload = {
        "sha256_plain": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "sha256_prefixed": "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        "entity_id": "asr:source_file:abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
        "uuid_v4": "550e8400-e29b-41d4-a716-446655440000",
        "file_path_unix": "/home/reviewer/projects/target/src/auth/password_token_validator.cpp",
        "file_path_rel": "src/security/secret_redaction_policy.py",
        "url_no_creds": "https://github.com/org/repo/blob/main/src/auth.c?email=user@example.com",
        "models": ["claude-opus-5.5", "claude-sonnet-5.5", "claude-haiku-4-5-20251001", "gpt-6.3-astra", "gemini-4-carbon"],
        "cwes": ["CWE-798", "CWE-89", "CWE-259", "CWE-522"],
        "cli_flags": ["claude", "--max-tokens", "8192", "--output-format=json"],
        "task_slug": "task-0123456789abcdef0123456789abcdef",
        "message": (
            "The authorization middleware checks password complexity, bearer responsibilities, "
            "and session token expiration on CWE-798 paths without exposing credentials."
        ),
        "detail": "Completed 42 checks across 12 files in 185ms; 0 coverage gaps.",
    }

    for key, val in benign_payload.items():
        if isinstance(val, str):
            assert redact_secret_text(val) == val, f"false positive in redact_secret_text on {key}"
    assert redact_secret_values(benign_payload) == benign_payload

    # Verify PipelineLog and EventLog preserve every benign value without <redacted> or [REDACTED]
    log_root = tmp_path / "benign-logs"
    plog = PipelineLog(log_root)
    elog = EventLog(log_root / "events.jsonl", pipeline=plog, base={"run_id": "r1"})
    written = plog.write("CHECK_COMPLETED", run_id="r1", message=benign_payload["message"], details=benign_payload)
    elog.write("UNIT_CHECK", **benign_payload)

    assert written["message"] == benign_payload["message"]
    assert written["details"] == benign_payload
    serialized_plog = plog.path.read_text(encoding="utf-8")
    serialized_elog = (log_root / "events.jsonl").read_text(encoding="utf-8")
    for marker in ("<redacted>", "[REDACTED]", "[REDACTED_JWT]", "[REDACTED_PRIVATE_KEY]"):
        assert marker not in serialized_plog
        assert marker not in serialized_elog

    # Verify recording.py preserves benign payloads byte-for-byte and keeps distinct keys + verifier blindness
    req_a = ReviewModelRequest(
        schema="appsec-review/worker-turn/1",
        role="independent_verifier",
        persona="generalist",
        stack_profile="cpp",
        guidance_bundle_sha256="a" * 64,
        guidance_text="Verify claim.",
        task_input=benign_payload,
        transcript=(),
        provider="copilot-sdk",
        model="claude-opus-5.5",
        reasoning="high",
        max_input_tokens=64_000,
        max_output_tokens=8_000,
        cell_id="cell-benign-1",
    )
    key_a, masked_a = request_key(req_a)
    assert masked_a["task_input"] == benign_payload

    # Distinct secrets still hash to distinct recording keys while both redact cleanly on disk
    tok_1 = "ghp_" + ("1" * 24)
    tok_2 = "ghp_" + ("2" * 24)
    req_s1 = replace(req_a, task_input={"detail": f"seen {tok_1}"})
    req_s2 = replace(req_a, task_input={"detail": f"seen {tok_2}"})
    key_s1, masked_s1 = request_key(req_s1)
    key_s2, masked_s2 = request_key(req_s2)
    assert key_s1 != key_s2
    assert tok_1 not in json.dumps(masked_s1)
    assert tok_2 not in json.dumps(masked_s2)

    # Execution request_sha256 and is_valid_verifier_request_check stay 100% deterministic
    monkeypatch.setenv(MODE_ENVIRONMENT, "record")
    rec_run = tmp_path / "runs" / "verifier-run"
    with unit_scope(run_root=rec_run, job_id="job_inference_security_review", repository_root=tmp_path, target_root=tmp_path):
        engine = Execution(timeout_seconds=30, max_calls=2)
        reply = {"schema": "appsec-review/worker-turn/1", "action": "final", "result": {"ok": True}}
        engine.call(recorded(lambda _r, **_: ModelResult(reply, input_tokens=5, output_tokens=5)), req_a, timeout_seconds=5)
        expected_sha = hashlib.sha256(canonical_json(asdict(req_a))).hexdigest()
        assert engine.receipts[-1].request_sha256 == expected_sha

    raw_bytes = json.dumps(asdict(req_a), sort_keys=True, default=str).encode("utf-8")
    markers_sha = hashlib.sha256(b"forbidden-red-narrative").hexdigest()
    blindness_check = {
        "schema": VERIFIER_REQUEST_CHECK_SCHEMA,
        "cell_id": req_a.cell_id,
        "attempt": 1,
        "markers_sha256": markers_sha,
        "request_sha256s": [hashlib.sha256(raw_bytes).hexdigest()],
        "contains_forbidden_marker": False,
    }
    assert is_valid_verifier_request_check(
        blindness_check,
        cell_id=req_a.cell_id,
        attempt=1,
        markers_sha256=markers_sha,
    )
