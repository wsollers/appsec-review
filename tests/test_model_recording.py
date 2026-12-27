from __future__ import annotations

import hashlib
import json
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
import threading

import pytest

from appsec_review.inference import ModelRequest, ModelResult
from appsec_review.inference import recording
from appsec_review.inference.recording import (
    request_key,
    MODE_ENVIRONMENT, REPLAY_ENVIRONMENT, ModelReplayMiss, recorded, unit_scope)
from appsec_review.inference.errors import (
    ExecutionContractError, ExecutionLimit, ModelCancelled, ModelOutputError, ModelTimeout, PromptLimitExceeded,
    ProviderError,
)
from appsec_review.inference.usage import Usage


def _request(root: Path, note: str = "plan") -> ModelRequest:
    return ModelRequest(
        schema="appsec-review/plan/1", persona="planner", role="build", guidance="g",
        summary={"target": f"{root}/targets/relay/src/main.cpp", "note": note},
        allowed_scanners=(), allowed_build_systems=("cmake",), allowed_components=(),
        allowed_paths=("src/main.cpp",), allowed_build_units=(), provider="anthropic-api",
        model="model", reasoning="low", max_input_tokens=10, max_output_tokens=10)


def _scope(root: Path, run_root: Path):
    return unit_scope(run_root=run_root, job_id="job_target_analysis_plan", repository_root=root,
                      target_root=root / "targets" / "relay")


def test_a_recorded_response_replays_for_the_same_request_under_other_roots(tmp_path, monkeypatch) -> None:
    container, host = tmp_path / "opt" / "app", tmp_path / "home" / "checkout"
    for root in (container, host):
        (root / "targets" / "relay").mkdir(parents=True)
    calls: list[ModelRequest] = []

    def live(request, *, timeout_seconds):
        calls.append(request)
        return ModelResult({"steps": [len(calls)]}, input_tokens=3, raw_response="{}")

    monkeypatch.setenv(MODE_ENVIRONMENT, "record")
    with _scope(container, container / "runs" / "r1"):
        first = recorded(live)(_request(container), timeout_seconds=5)
        repeated = recorded(live)(_request(container), timeout_seconds=5)

    monkeypatch.setenv(MODE_ENVIRONMENT, "replay")
    monkeypatch.setenv(REPLAY_ENVIRONMENT, str(container / "runs" / "r1" / recording.RECORDINGS))
    replay = recorded(lambda *args, **kwargs: pytest.fail("replay must not reach the model"))
    with _scope(host, host / "runs" / "r1"):
        assert replay(_request(host), timeout_seconds=5) == replace(
            first, usage_source="replay", usage_unavailable_reason="recorded_replay")
        assert replay(_request(host), timeout_seconds=5) == replace(
            repeated, usage_source="replay", usage_unavailable_reason="recorded_replay")
        with pytest.raises(ModelReplayMiss) as missed:
            replay(_request(host), timeout_seconds=5)
    assert len(calls) == 2 and first != repeated
    assert missed.value.sequence == 2


def test_a_request_the_recorder_never_made_fails_closed(tmp_path, monkeypatch) -> None:
    root = tmp_path / "app"
    (root / "targets" / "relay").mkdir(parents=True)
    monkeypatch.setenv(MODE_ENVIRONMENT, "replay")
    monkeypatch.setenv(REPLAY_ENVIRONMENT, str(tmp_path / "empty"))
    with _scope(root, root / "runs" / "r1"), pytest.raises(ModelReplayMiss) as missed:
        recorded(lambda *args, **kwargs: None)(_request(root, "other"), timeout_seconds=5)
    assert missed.value.request["summary"]["target"] == "<target>/src/main.cpp"
    kept, = (root / "runs" / "r1" / recording.RECORDINGS /
             "job_target_analysis_plan" / "misses").glob("*.json")
    assert json.loads(kept.read_text(encoding="utf-8"))["request"] == missed.value.request
    assert not (tmp_path / "empty").exists()


def test_the_environment_switch_is_validated_and_scoped(tmp_path, monkeypatch) -> None:
    root = tmp_path / "app"
    live = lambda request, *, timeout_seconds: ModelResult({"ok": True})  # noqa: E731
    monkeypatch.delenv(MODE_ENVIRONMENT, raising=False)
    assert recorded(live)(_request(root), timeout_seconds=5).proposal == {"ok": True}
    monkeypatch.setenv(MODE_ENVIRONMENT, "record")
    assert recorded(live)(_request(root), timeout_seconds=5).proposal == {"ok": True}
    monkeypatch.setenv(MODE_ENVIRONMENT, "replay")
    with pytest.raises(RuntimeError, match="outside a job unit"):
        recorded(live)(_request(root), timeout_seconds=5)
    monkeypatch.setenv(MODE_ENVIRONMENT, "sometimes")
    with pytest.raises(ValueError, match="record, reuse, renew or replay"):
        recorded(live)(_request(root), timeout_seconds=5)


def test_a_failed_call_is_recorded_and_replays_as_the_same_failure(tmp_path, monkeypatch) -> None:
    from appsec_review.inference import ModelOutputError

    container = tmp_path / "opt" / "app"
    (container / "targets" / "relay").mkdir(parents=True)

    def live(request, *, timeout_seconds):
        if request.summary["note"] == "first":
            raise ModelOutputError("expected exactly one proposal JSON object, found 0")
        if request.summary["note"] == "second":
            raise TimeoutError("model call timed out")
        return ModelResult({"ok": True}, input_tokens=1, raw_response="{}")

    monkeypatch.setenv(MODE_ENVIRONMENT, "record")
    with _scope(container, container / "runs" / "r1"):
        for note in ("first", "second"):
            with pytest.raises(Exception):
                recorded(live)(_request(container, note), timeout_seconds=5)
        recorded(live)(_request(container, "third"), timeout_seconds=5)

    monkeypatch.setenv(MODE_ENVIRONMENT, "replay")
    monkeypatch.setenv(REPLAY_ENVIRONMENT, str(container / "runs" / "r1" / recording.RECORDINGS))
    replay = recorded(lambda *args, **kwargs: pytest.fail("a replay must not call the model"))
    with _scope(container, container / "runs" / "r1"):
        with pytest.raises(ModelOutputError) as first:
            replay(_request(container, "first"), timeout_seconds=5)
        with pytest.raises(ModelTimeout) as second:
            replay(_request(container, "second"), timeout_seconds=5)
        assert replay(_request(container, "third"), timeout_seconds=5).proposal == {"ok": True}
    assert str(first.value) == "expected exactly one proposal JSON object, found 0"
    assert str(second.value) == "model call timed out"


def _record_one(root, monkeypatch, *, result=None, error=None):
    def live(*args, **kwargs):
        if error is not None:
            raise error
        return result or ModelResult({"ok": True}, input_tokens=11, output_tokens=7)

    monkeypatch.setenv(MODE_ENVIRONMENT, "record")
    with _scope(root, root / "runs" / "recorded"):
        if error is not None:
            with pytest.raises(type(error)) as raised:
                recorded(live)(_request(root), timeout_seconds=5)
            assert raised.value is error
        else:
            recorded(live)(_request(root), timeout_seconds=5)
    source = root / "runs" / "recorded" / recording.RECORDINGS
    path, = (source / "job_target_analysis_plan").glob("*.json")
    return source, path


def _rewrite(path, document):
    """Store an edited document under a matching hash, so that the check of the edited field decides."""
    content = {name: value for name, value in document.items() if name != "document_sha256"}
    if "document_sha256" in document:
        raw = json.dumps(content, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        content["document_sha256"] = hashlib.sha256(raw.encode("utf-8")).hexdigest()
    path.write_text(json.dumps(content), encoding="utf-8")


def _replay_one(root, source, monkeypatch):
    monkeypatch.setenv(MODE_ENVIRONMENT, "replay")
    monkeypatch.setenv(REPLAY_ENVIRONMENT, str(source))
    with _scope(root, root / "runs" / "replayed"):
        return recorded(lambda *a, **kw: pytest.fail("provider reached during replay"))(
            _request(root), timeout_seconds=5)


@pytest.mark.parametrize("error", [
    ModelTimeout("bounded timeout", code="deadline"),
    ModelCancelled("stop requested"),
    ProviderError("network unavailable", retryable=True, code="network"),
    ProviderError("authentication unavailable", code="authentication_missing"),
    ModelOutputError("invalid reply", raw_response="raw", rejected_output="reject"),
    ExecutionLimit("max_calls"),
    PromptLimitExceeded(tokens=59_424, cap=50_000),
    TypeError("programming bug"),
    RuntimeError("unexpected application error"),
])
def test_closed_error_round_trip(tmp_path, monkeypatch, error):
    source, path = _record_one(tmp_path, monkeypatch, error=error)
    doc = json.loads(path.read_text())
    assert "result" not in doc and doc["schema"] == recording.SCHEMA
    expected = ExecutionContractError if type(error) in (TypeError, RuntimeError) else type(error)
    with pytest.raises(expected) as raised:
        _replay_one(tmp_path, source, monkeypatch)
    if expected is ExecutionContractError:
        assert type(raised.value) is ExecutionContractError
        assert type(error).__name__ in str(raised.value)
    else:
        assert str(raised.value) == str(error)
    for name in ("code", "retryable", "raw_response", "rejected_output", "tokens", "cap"):
        if hasattr(error, name):
            assert getattr(raised.value, name) == getattr(error, name)


def test_subprocess_timeout_recording_never_retains_command(tmp_path, monkeypatch):
    import subprocess
    source, path = _record_one(tmp_path, monkeypatch,
        error=subprocess.TimeoutExpired(["secret-command", "secret-argument"], 1, output="secret-output"))
    assert "secret" not in path.read_text()
    with pytest.raises(ModelTimeout, match="model transport timed out"):
        _replay_one(tmp_path, source, monkeypatch)


def test_replay_usage_is_historical_not_new_spend_and_counts_reset_per_invocation(tmp_path, monkeypatch):
    source, _ = _record_one(tmp_path, monkeypatch)
    for _ in range(2):
        result = _replay_one(tmp_path, source, monkeypatch)
        assert (result.input_tokens, result.output_tokens) == (11, 7)
        assert result.usage_source == "replay"
        assert Usage.from_result(result).actual == {
            "input_tokens": None, "output_tokens": None, "cache_tokens": None}


@pytest.mark.parametrize("value", [-1, True, 2.5, "3", None])
def test_live_recording_normalizes_unknown_usage(tmp_path, monkeypatch, value):
    source, path = _record_one(tmp_path, monkeypatch,
                              result=ModelResult({}, input_tokens=value, output_tokens=2))
    assert json.loads(path.read_text())["result"]["input_tokens"] is None
    result = _replay_one(tmp_path, source, monkeypatch)
    assert result.input_tokens is None and result.output_tokens == 2


def test_identical_concurrent_calls_reserve_sequence_before_completion(tmp_path, monkeypatch):
    started, release = threading.Event(), threading.Event()
    lock = threading.Lock()
    calls = 0

    def live(*args, **kwargs):
        nonlocal calls
        with lock:
            ordinal = calls
            calls += 1
        if ordinal == 0:
            started.set()
            assert release.wait(5)
        return ModelResult({"ordinal": ordinal})

    monkeypatch.setenv(MODE_ENVIRONMENT, "record")
    with _scope(tmp_path, tmp_path / "runs" / "recorded"), ThreadPoolExecutor(2) as pool:
        first = pool.submit(recorded(live), _request(tmp_path), timeout_seconds=5)
        assert started.wait(5)
        try:
            assert pool.submit(recorded(live), _request(tmp_path), timeout_seconds=5).result(5).proposal == {
                "ordinal": 1}
        finally:
            release.set()
        assert first.result(5).proposal == {"ordinal": 0}
    source = tmp_path / "runs" / "recorded" / recording.RECORDINGS
    monkeypatch.setenv(MODE_ENVIRONMENT, "replay")
    monkeypatch.setenv(REPLAY_ENVIRONMENT, str(source))
    with _scope(tmp_path, tmp_path / "runs" / "replay"):
        replay = recorded(lambda *a, **kw: pytest.fail("unexpected live call"))
        assert [replay(_request(tmp_path), timeout_seconds=5).proposal["ordinal"]
                for _ in range(2)] == [0, 1]


def test_a_recorded_error_is_retried_live_by_a_rerun_and_appended(tmp_path, monkeypatch):
    """A repair re-runs a job under the same run root. A request whose only recording is an error is
    tried again and the new outcome is recorded after it. Regression for smoke-cpp run 2026-11-14-0001,
    where dependency_intelligence attempt_0002 refused with "stale model recording exists at dispatch
    admission"."""
    source, first = _record_one(tmp_path, monkeypatch, error=ModelOutputError("found 0"))
    live = lambda *args, **kwargs: ModelResult({"ok": "again"}, input_tokens=1, output_tokens=1)
    monkeypatch.setenv(MODE_ENVIRONMENT, "record")
    with _scope(tmp_path, tmp_path / "runs" / "recorded"):
        result = recorded(live)(_request(tmp_path), timeout_seconds=5)
    assert result.proposal == {"ok": "again"}
    paths = sorted((source / "job_target_analysis_plan").glob("*.json"))
    assert [path.name.rsplit(".", 2)[1] for path in paths] == ["0000", "0001"]
    assert paths[0] == first and "error" in json.loads(first.read_text())
    assert json.loads(paths[1].read_text())["result"]["proposal"] == {"ok": "again"}


@pytest.mark.parametrize("mutation", [
    lambda d: d.update(job_id="other"),
    lambda d: d.update(key="0" * 64),
    lambda d: d.update(sequence=True),
    lambda d: d.update(sequence="0"),
    lambda d: d.update(sequence=1),
    lambda d: d["request"]["summary"].update(note="changed"),
    lambda d: d.update(origin="0" * 32),
    lambda d: d.update(extra="unrecognized"),
    lambda d: d.update(error={"category": "timeout", "message": "", "code": "deadline"}),
    lambda d: d.pop("result"),
    lambda d: d["result"].update(input_tokens=True),
    lambda d: d["result"].update(output_tokens=-1),
    lambda d: d["result"].update(cache_tokens=1.1),
    lambda d: d["result"].update(cache_write_tokens=True),
    lambda d: d["result"].update(client_reused="yes"),
    lambda d: d["result"].update(client_cold_start_ms=-1),
    lambda d: d["result"].update(model_answer="stop"),
    lambda d: d["result"].update(raw_response=17),
    lambda d: d["result"].update(served_provider=[]),
    lambda d: d["result"].update(usage_source="cache"),
    lambda d: d["result"].pop("usage_source"),
    lambda d: d["result"].update(proposal=[]),
    lambda d: d["result"]["proposal"].update(number=float("nan")),
    lambda d: d["result"]["proposal"].update(number=float("inf")),
    lambda d: d["result"]["proposal"].update(number=2 ** 64),
    lambda d: d["result"].update(usage_unavailable_reason="x" * 257),
])
def test_malformed_or_stale_recording_fails_closed(tmp_path, monkeypatch, mutation):
    source, path = _record_one(tmp_path, monkeypatch)
    doc = json.loads(path.read_text())
    mutation(doc)
    _rewrite(path, doc)
    with pytest.raises(ExecutionContractError):
        _replay_one(tmp_path, source, monkeypatch)


@pytest.mark.parametrize("error", [
    {"category": "other", "message": "bad"},
    {"category": "timeout", "message": [], "code": "deadline"},
    {"category": "timeout", "message": "", "code": "bad code"},
    {"category": "provider", "message": "", "code": "network", "retryable": 1},
    {"category": "cancelled", "message": "", "code": "execute_command"},
    {"category": "schema", "message": "", "raw_response": "x", "rejected_output": 3},
    {"category": "schema", "message": "", "raw_response": "x"},
    {"category": "contract", "message": "", "code": "application_contract_failure",
     "exception_type": "fake", "module": "os"},
    {"category": "budget", "message": "other", "code": "max_calls"},
])
def test_error_fields_are_closed_and_strict(tmp_path, monkeypatch, error):
    source, path = _record_one(tmp_path, monkeypatch, error=ModelTimeout())
    doc = json.loads(path.read_text())
    doc["error"] = {**error, "notes": [], "cause": None}
    _rewrite(path, doc)
    with pytest.raises(ExecutionContractError):
        _replay_one(tmp_path, source, monkeypatch)


@pytest.mark.parametrize("raw", ['{"schema":', "[]", '{"key":1,"key":2}', '{"a":' + "[" * 1000])
def test_malformed_json_is_explicit_contract_failure(tmp_path, monkeypatch, raw):
    source, path = _record_one(tmp_path, monkeypatch)
    path.write_text(raw)
    with pytest.raises(ExecutionContractError):
        _replay_one(tmp_path, source, monkeypatch)


def test_v2_requires_bound_recording_root(tmp_path, monkeypatch):
    source, _ = _record_one(tmp_path, monkeypatch)
    (source / recording._ROOT_FILE).unlink()
    with pytest.raises(ExecutionContractError, match="source root"):
        _replay_one(tmp_path, source, monkeypatch)


def test_replay_source_cannot_change_within_an_invocation(tmp_path, monkeypatch):
    source, _ = _record_one(tmp_path, monkeypatch)
    monkeypatch.setenv(MODE_ENVIRONMENT, "replay")
    monkeypatch.setenv(REPLAY_ENVIRONMENT, str(source))
    with _scope(tmp_path, tmp_path / "runs" / "replay"):
        replay = recorded(lambda *a, **kw: pytest.fail("unexpected provider call"))
        replay(_request(tmp_path), timeout_seconds=5)
        monkeypatch.setenv(REPLAY_ENVIRONMENT, str(tmp_path / "other"))
        with pytest.raises(ExecutionContractError, match="source changed"):
            replay(_request(tmp_path), timeout_seconds=5)


def test_v1_success_is_readable_without_guessing_error_semantics(tmp_path, monkeypatch):
    source, path = _record_one(tmp_path, monkeypatch)
    doc = json.loads(path.read_text())
    doc["schema"] = recording._LEGACY_SCHEMA
    for name in ("origin", "run_id", "unit_id", "attempt_id", "wire_sha256", "after", "redacted",
                 "document_sha256"):
        doc.pop(name)
    doc["result"].pop("usage_source")
    doc["result"].pop("usage_unavailable_reason")
    _rewrite(path, doc)
    (source / recording._ROOT_FILE).unlink()
    assert _replay_one(tmp_path, source, monkeypatch).input_tokens == 11
    for name in ("TimeoutError", "TimeoutExpired", "ModelOutputError", "RuntimeError", "CustomError"):
        doc["result"] = None
        doc["error"] = {"type": name, "message": "old failure"}
        _rewrite(path, doc)
        with pytest.raises(ExecutionContractError, match="v1 recorded errors"):
            _replay_one(tmp_path, source, monkeypatch)


def test_a_recorded_result_is_served_to_a_rerun_without_another_live_call(tmp_path, monkeypatch):
    """A run answers each request once: a re-run attempt that repeats a recorded request receives the
    recorded result, never a second live call, and the recording is left as it was."""
    _, path = _record_one(tmp_path, monkeypatch)
    before = path.read_bytes()
    with _scope(tmp_path, tmp_path / "runs" / "recorded"):
        result = recorded(lambda *a, **kw: pytest.fail("recorded request reached the provider"))(
            _request(tmp_path), timeout_seconds=5)
    assert result.proposal == {"ok": True} and result.usage_source == "replay"
    assert path.read_bytes() == before
    assert sorted(path.parent.glob("*.json")) == [path]


def test_publication_is_complete_and_immutable(tmp_path, monkeypatch):
    link = recording.os.link
    observed = []

    def check(staging, destination):
        assert not destination.exists()
        observed.append(json.loads(staging.read_text()))
        link(staging, destination)

    monkeypatch.setattr(recording.os, "link", check)
    _, path = _record_one(tmp_path, monkeypatch)
    assert len(observed) == 2
    assert observed[1]["result"]["proposal"] == {"ok": True}
    assert list(path.parent.glob("*.pending")) == []
    monkeypatch.setattr(recording.os, "link", link)
    before = path.read_bytes()
    with pytest.raises(ExecutionContractError, match="stale or competing"):
        recording._publish(path, {"different": True})
    assert path.read_bytes() == before


def test_cancellation_survives_recording_write_failure(tmp_path, monkeypatch):
    publish = recording._publish

    def fail_record(path, doc):
        if "error" in doc:
            raise OSError("disk full")
        publish(path, doc)

    monkeypatch.setattr(recording, "_publish", fail_record)
    cancelled = ModelCancelled("stop")
    monkeypatch.setenv(MODE_ENVIRONMENT, "record")
    with _scope(tmp_path, tmp_path / "runs" / "recorded"):
        def live(*a, **kw):
            raise cancelled
        with pytest.raises(ModelCancelled) as raised:
            recorded(live)(_request(tmp_path), timeout_seconds=5)
    assert raised.value is cancelled
    assert raised.value.__cause__ is None and not hasattr(raised.value, "__notes__")


def test_miss_diagnostic_failure_is_visible(tmp_path, monkeypatch):
    monkeypatch.setenv(MODE_ENVIRONMENT, "replay")
    monkeypatch.setenv(REPLAY_ENVIRONMENT, str(tmp_path / "empty"))
    monkeypatch.setattr(recording, "_publish", lambda *a: (_ for _ in ()).throw(OSError("disk full")))
    with _scope(tmp_path, tmp_path / "runs" / "replay"):
        with pytest.raises(ModelReplayMiss) as raised:
            recorded(lambda *a, **kw: pytest.fail("replay reached model"))(_request(tmp_path), timeout_seconds=5)
    assert raised.value.diagnostic_error == "replay miss diagnostic publication failed"
    assert raised.value.__notes__ == [raised.value.diagnostic_error]


def test_a_paid_answer_survives_a_recording_that_cannot_be_written(tmp_path, monkeypatch):
    publish = recording._publish

    def fail_result(path, document):
        if "result" in document:
            raise OSError(28, "No space left on device")
        publish(path, document)

    monkeypatch.setattr(recording, "_publish", fail_result)
    for mode in ("record", "reuse"):
        monkeypatch.setenv(MODE_ENVIRONMENT, mode)
        events = []
        with unit_scope(run_root=tmp_path / "runs" / mode, job_id="job_target_analysis_plan", repository_root=None,
                        target_root=None, events=lambda name, **fields: events.append((name, fields))):
            result = recorded(lambda *a, **kw: ModelResult({"paid": True}))(_request(tmp_path), timeout_seconds=5)
        assert result.proposal == {"paid": True} and result.usage_source == "provider"
        (fault, detail), (summary, counts) = events
        assert fault == "MODEL_RECORDING_FAULT" and "No space left on device" in detail["reason"]
        assert summary == "MODEL_RECORDING_SUMMARY"
        assert (counts["live"], counts["recorded"], counts["not_recorded"]) == (1, 0, 1)


def test_schema_repair_replays_exact_bounded_evidence(tmp_path, monkeypatch):
    original = ModelOutputError("bad reply", raw_response='{"result": "not JSON"}',
                                rejected_output="not JSON")

    def live(req, **kwargs):
        if not req.repair_errors:
            raise original
        return ModelResult({"repaired": True})

    def exchange():
        wrapped = recorded(live)
        with pytest.raises(ModelOutputError) as raised:
            wrapped(_request(tmp_path), timeout_seconds=5)
        repaired = replace(_request(tmp_path), repair_errors=(str(raised.value),),
                           prior_response=raised.value.rejected_output)
        assert raised.value.raw_response == original.raw_response
        assert wrapped(repaired, timeout_seconds=5).proposal == {"repaired": True}

    monkeypatch.setenv(MODE_ENVIRONMENT, "record")
    with _scope(tmp_path, tmp_path / "runs" / "recorded"):
        exchange()
    monkeypatch.setenv(MODE_ENVIRONMENT, "replay")
    monkeypatch.setenv(REPLAY_ENVIRONMENT, str(tmp_path / "runs" / "recorded" / recording.RECORDINGS))
    with _scope(tmp_path, tmp_path / "runs" / "replay"):
        exchange()


def test_oversized_error_evidence_is_rejected_not_silently_truncated(tmp_path, monkeypatch):
    error = ModelOutputError("bad reply", raw_response="a" * (recording._RESPONSE_BYTES + 1))
    monkeypatch.setenv(MODE_ENVIRONMENT, "record")
    with _scope(tmp_path, tmp_path / "runs" / "recorded"):
        def live(*a, **kw):
            raise error
        with pytest.raises(ModelOutputError) as raised:
            recorded(live)(_request(tmp_path), timeout_seconds=5)
    assert raised.value is error
    assert raised.value.__cause__ is None and not hasattr(raised.value, "__notes__")
    assert not list((tmp_path / "runs" / "recorded" / recording.RECORDINGS /
                     "job_target_analysis_plan").glob("*.json"))


@pytest.mark.parametrize("value", [-(2 ** 63), 0, 2 ** 63, 2 ** 64 - 1])
def test_request_integers_span_signed_and_unsigned_64_bit(tmp_path, value):
    """A request integer is bounded like the data it carries: signed 64-bit below, unsigned 64-bit
    above, so a debug-symbol address (unsigned 64-bit) canonicalises."""
    request = replace(_request(tmp_path), summary={"address": value})
    key, masked = request_key(request)
    assert len(key) == 64 and masked["summary"]["address"] == value


@pytest.mark.parametrize("value", [-(2 ** 63) - 1, 2 ** 64])
def test_request_integers_beyond_64_bits_are_explicit_contract_failures(tmp_path, value):
    request = replace(_request(tmp_path), summary={"address": value})
    with pytest.raises(ExecutionContractError, match="integer exceeds its bound"):
        request_key(request)


def test_the_debug_symbol_tool_catalog_canonicalises_in_a_review_request():
    """Regression for smoke-cpp run 2026-11-14-0002: every inference_security_review cell failed at its
    first turn with "model recording integer exceeds its bound", because the catalog of granted tools in
    task_input declares the debug-symbol address maximum as 2**64 - 1."""
    from appsec_review.debug_symbols.contract import QUERY_TOOL
    from appsec_review.guidance.cards import review_tool_catalog
    from appsec_review.inference import ReviewModelRequest
    catalog = review_tool_catalog([QUERY_TOOL])
    assert catalog[0]["parameters"]["properties"]["address"]["maximum"] == 2 ** 64 - 1
    request = ReviewModelRequest("appsec-review/worker-turn/1", "remediation_reviewer", "generalist", "generic",
                                 "4" * 64, "guidance", {"turn_protocol": {"tool_catalog": catalog}}, (),
                                 "offline", "fixture", "high", 32000, 8000)
    key, masked = request_key(request)
    assert len(key) == 64
    assert masked["task_input"]["turn_protocol"]["tool_catalog"][0]["name"] == QUERY_TOOL


def test_oversized_document_and_overdeep_json_are_explicit_contract_failures(tmp_path, monkeypatch):
    source, path = _record_one(tmp_path, monkeypatch)
    original = json.loads(path.read_text())
    path.write_bytes(b" " * (recording._DOCUMENT_BYTES + 1))
    with pytest.raises(ExecutionContractError, match="bounded regular"):
        _replay_one(tmp_path, source, monkeypatch)
    value = {}
    for _ in range(70):
        value = {"nested": value}
    original["result"]["proposal"] = value
    _rewrite(path, original)
    with pytest.raises(ExecutionContractError, match="structure bounds"):
        _replay_one(tmp_path, source, monkeypatch)


def test_recording_symlink_is_not_followed(tmp_path, monkeypatch):
    source, path = _record_one(tmp_path, monkeypatch)
    target = tmp_path / "external.json"
    path.rename(target)
    path.symlink_to(target)
    with pytest.raises(ExecutionContractError, match="unreadable"):
        _replay_one(tmp_path, source, monkeypatch)


def test_recording_writes_cannot_follow_a_run_directory_symlink(tmp_path, monkeypatch):
    run = tmp_path / "runs" / "recorded"
    outside = tmp_path / "other"
    run.mkdir(parents=True)
    outside.mkdir()
    (run / "data").symlink_to(outside, target_is_directory=True)
    monkeypatch.setenv(MODE_ENVIRONMENT, "record")
    with _scope(tmp_path, run):
        live = recorded(lambda *a, **kw: ModelResult({"ok": True}))
        assert live(_request(tmp_path), timeout_seconds=5).proposal == {"ok": True}
    assert list(outside.iterdir()) == []


def test_changed_root_identity_during_a_unit_is_detected(tmp_path, monkeypatch):
    source, _ = _record_one(tmp_path, monkeypatch)
    monkeypatch.setenv(MODE_ENVIRONMENT, "replay")
    monkeypatch.setenv(REPLAY_ENVIRONMENT, str(source))
    with _scope(tmp_path, tmp_path / "runs" / "replay"):
        replay = recorded(lambda *a, **kw: pytest.fail("provider called during replay"))
        replay(_request(tmp_path), timeout_seconds=5)
        (source / recording._ROOT_FILE).write_text(json.dumps({
            "schema": recording._ROOT_SCHEMA, "recording_id": "0" * 32, "run_id": "recorded"}))
        with pytest.raises(ExecutionContractError, match="identity changed"):
            replay(_request(tmp_path), timeout_seconds=5)


def test_cancelled_replay_preserves_secondary_cleanup_failure_and_notes(tmp_path, monkeypatch):
    cancelled = ModelCancelled("stop")
    cancelled.add_note("cleanup unconfirmed")
    cancelled.__cause__ = ExecutionContractError("Copilot session abort failed")
    source, _ = _record_one(tmp_path, monkeypatch, error=cancelled)
    with pytest.raises(ModelCancelled) as replayed:
        _replay_one(tmp_path, source, monkeypatch)
    assert replayed.value.__notes__ == ["cleanup unconfirmed"]
    assert isinstance(replayed.value.__cause__, ExecutionContractError)
    assert "Copilot session abort failed" in str(replayed.value.__cause__)


@pytest.mark.parametrize("mutate", [
    lambda error: error.update(notes="not a list"),
    lambda error: error.update(notes=["n"] * 9),
    lambda error: error.update(notes=[3]),
    lambda error: error.update(notes=["n" * 1025]),
    lambda error: error.update(cause=[]),
    lambda error: error.pop("cause"),
    lambda error: error.pop("notes"),
])
def test_closed_secondary_error_evidence(tmp_path, monkeypatch, mutate):
    source, path = _record_one(tmp_path, monkeypatch, error=ModelCancelled("stop"))
    doc = json.loads(path.read_text())
    mutate(doc["error"])
    _rewrite(path, doc)
    with pytest.raises(ExecutionContractError):
        _replay_one(tmp_path, source, monkeypatch)


# ----------------------------------------------------------------------------------------- T-5022
T5022 = Path(__file__).parent / "fixtures" / "dependency_intelligence" / "t5022"


def _contract_failure() -> ModelOutputError:
    fixture = json.loads((T5022 / "failed-first-attempt.json").read_text(encoding="utf-8"))
    return ModelOutputError(fixture["error_message"], raw_response=json.dumps(fixture["reply"]),
                            rejected_output=fixture["rejected_output"], failure_class="schema_mismatch",
                            stop_reason=fixture["reply"]["stop_reason"],
                            usage={"input_tokens": 2, "output_tokens": 910, "cache_tokens": 2234},
                            raw_response_truncated=False)


def test_a_schema_failure_records_its_class_stop_reason_usage_and_truncation_and_replays_them(tmp_path, monkeypatch):
    error = _contract_failure()
    source, path = _record_one(tmp_path, monkeypatch, error=error)
    recorded_error = json.loads(path.read_text())["error"]
    assert recorded_error["category"] == "schema"
    assert recorded_error["failure_class"] == "schema_mismatch"
    assert recorded_error["stop_reason"] == "end_turn"
    assert recorded_error["usage"] == {"input_tokens": 2, "output_tokens": 910, "cache_tokens": 2234}
    assert recorded_error["raw_response_truncated"] is False
    assert recorded_error["rejected_output"].lstrip().startswith("```json")
    with pytest.raises(ModelOutputError) as replayed:
        _replay_one(tmp_path, source, monkeypatch)
    for name in ("failure_class", "stop_reason", "usage", "raw_response_truncated", "raw_response", "rejected_output"):
        assert getattr(replayed.value, name) == getattr(error, name)


def test_a_schema_failure_recorded_before_the_diagnostics_existed_still_replays(tmp_path, monkeypatch):
    """Run 2026-11-14-0005 wrote schema envelopes with only raw_response and rejected_output."""
    source, path = _record_one(tmp_path, monkeypatch, error=_contract_failure())
    doc = json.loads(path.read_text())
    doc["error"] = {key: value for key, value in doc["error"].items()
                    if key in {"category", "message", "raw_response", "rejected_output", "notes", "cause"}}
    _rewrite(path, doc)
    with pytest.raises(ModelOutputError) as replayed:
        _replay_one(tmp_path, source, monkeypatch)
    assert replayed.value.failure_class is None and replayed.value.stop_reason is None
    assert replayed.value.usage is None and replayed.value.raw_response_truncated is False


@pytest.mark.parametrize("mutation", [
    {"failure_class": "surprise"},
    {"usage": {"input_tokens": 1}},
    {"usage": {"input_tokens": 1, "cache_write_tokens": 0}},
    {"usage": {"input_tokens": 1, "output_tokens": 2, "cache_tokens": None, "cache_write_tokens": False}},
    {"usage": {"input_tokens": -1, "output_tokens": None, "cache_tokens": None}},
    {"raw_response_truncated": "yes"},
    {"stop_reason": 7},
    {"diagnostic": "extra"},
])
def test_schema_failure_diagnostics_are_closed(tmp_path, monkeypatch, mutation):
    source, path = _record_one(tmp_path, monkeypatch, error=_contract_failure())
    doc = json.loads(path.read_text())
    doc["error"].update(mutation)
    _rewrite(path, doc)
    with pytest.raises(ExecutionContractError):
        _replay_one(tmp_path, source, monkeypatch)


def test_an_over_cap_reply_is_recorded_as_the_result_the_provider_returned(tmp_path, monkeypatch):
    """The recording boundary is the Infer call, inside the bounded execution: a complete reply whose
    output_tokens exceed the request cap is recorded as a result even though the execution then fails
    with ModelTokenCapExceeded (run 2026-11-17-0003's seven curation replies are in its recordings)."""
    from appsec_review.inference.errors import ModelTokenCapExceeded
    from appsec_review.inference.execution import Execution
    root = tmp_path / "app"
    (root / "targets" / "relay").mkdir(parents=True)
    reply = ModelResult({"steps": [1]}, input_tokens=3, output_tokens=9143, cache_tokens=0, raw_response="{}")
    monkeypatch.setenv(MODE_ENVIRONMENT, "record")
    with _scope(root, root / "runs" / "r1"):
        engine = Execution(timeout_seconds=20, max_calls=1)
        with pytest.raises(ModelTokenCapExceeded) as caught:
            engine.call(recorded(lambda request, *, timeout_seconds: reply),
                        replace(_request(root), max_input_tokens=10_000), timeout_seconds=5)
    assert caught.value.result.proposal == reply.proposal and (caught.value.tokens, caught.value.cap) == (9143, 10)
    kept, = (root / "runs" / "r1" / recording.RECORDINGS / "job_target_analysis_plan").glob("*.json")
    document = json.loads(kept.read_text(encoding="utf-8"))
    assert "error" not in document
    assert document["result"]["proposal"] == {"steps": [1]} and document["result"]["output_tokens"] == 9143


def test_optional_recorded_counters_replay_without_live_connection_or_charge(tmp_path, monkeypatch):
    source, path = _record_one(tmp_path, monkeypatch, result=ModelResult(
        {}, input_tokens=7, cache_write_tokens=0, client_reused=False, client_cold_start_ms=13,
        model_answer={"finish_reason": "stop", "parts": 1}))
    doc = json.loads(path.read_text())
    assert doc["result"]["client_reused"] is False and doc["result"]["client_cold_start_ms"] == 13
    assert doc["result"]["model_answer"] == {"finish_reason": "stop", "parts": 1}
    replay = _replay_one(tmp_path, source, monkeypatch)
    assert replay.client_reused is replay.client_cold_start_ms is replay.model_answer is None
    assert replay.cache_write_tokens == 0 and Usage.from_result(replay).actual_cache_write_tokens is None
    for key in ("cache_write_tokens", "client_reused", "client_cold_start_ms", "model_answer"):
        del doc["result"][key]
    _rewrite(path, doc)
    old = _replay_one(tmp_path, source, monkeypatch)
    assert old.input_tokens == 7 and old.cache_write_tokens is old.client_reused is old.client_cold_start_ms is None


def test_failed_cli_cache_write_alias_replays_as_diagnostic_usage(tmp_path, monkeypatch):
    from appsec_review.inference.claude_cli import contract_failure
    raw = json.dumps({"result": "invalid", "usage": {"input_tokens": 3, "cache_creation_input_tokens": 0}})
    error = contract_failure(ModelOutputError("bad reply"), raw, retained_bytes=1000)
    source, _ = _record_one(tmp_path, monkeypatch, error=error)
    with pytest.raises(ModelOutputError) as caught:
        _replay_one(tmp_path, source, monkeypatch)
    assert caught.value.usage == {"input_tokens": 3, "output_tokens": None, "cache_tokens": None, "cache_write_tokens": 0}
