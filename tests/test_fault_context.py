import json

import pytest

from appsec_review import fault_context as recorder
from appsec_review.observability.events import PipelineLog


def test_saturation_keeps_observer_and_never_leaks_another_runs_operations(tmp_path, monkeypatch):
    monkeypatch.setattr(recorder, "_LIMIT", 1)
    root = tmp_path / "a"
    primary = TimeoutError("not captured")
    with (recorder.fault_scope(tmp_path / "b", "b"), recorder.activity("other.run"),
          recorder.fault_scope(root, "a"), recorder.activity("worker.task")):
        with pytest.raises(TimeoutError) as caught:
            with recorder.activity("file.read_text"), recorder.activity("file.metadata", path="data/private"):
                raise primary
        ref = recorder.fault_context_fields(caught.value)
    [event] = list(PipelineLog(root).iterate())
    details = event["details"]
    assert ref == {"fault_context_id": details["fault_context_id"]}
    assert [op["phase"] for op in details["operations"]] == ["worker.task", "file.metadata"]
    assert details["active_omitted"] == 1
    assert details["observing_operation_id"] == details["operations"][-1]["operation_id"]
    assert all(op["elapsed_ns"] >= 0 for op in details["operations"])
    assert "private" not in json.dumps(details)
    assert recorder.fault_context_fields(RuntimeError("unobserved")) == {}


def test_failed_diagnostic_write_does_not_replace_primary_or_invent_reference(tmp_path, monkeypatch):
    with pytest.raises(ValueError) as caught, recorder.fault_scope(tmp_path, "run"), recorder.activity("file.metadata"):
        raise ValueError("primary")

    def broken(*args, **kwargs):
        raise OSError("unavailable")

    monkeypatch.setattr(PipelineLog, "write", broken)
    try:
        raise RuntimeError("unit") from caught.value
    except RuntimeError as wrapped:
        assert recorder.fault_context_fields(wrapped) == {}
        assert wrapped.__cause__ is caught.value and str(caught.value) == "primary"
