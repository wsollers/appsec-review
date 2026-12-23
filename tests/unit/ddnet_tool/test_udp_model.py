"""tools/ddnet/udp_model.py states what an outside function does under every ID that the manifest gives it."""
from __future__ import annotations

from dataclasses import replace
import importlib.util
from pathlib import Path
import sys

import pytest

from appsec_review.lean.determination.component import ExternalAssumption

ROOT = Path(__file__).resolve().parents[3]


@pytest.fixture
def udp_model(monkeypatch):
    monkeypatch.setattr(sys, "path", list(sys.path))
    spec = importlib.util.spec_from_file_location("udp_model_under_test", ROOT / "tools/ddnet/udp_model.py")
    module = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(sys.modules, spec.name, module)
    spec.loader.exec_module(module)
    return module


def assumption(name: str, statement: str, formal: str | None = None) -> ExternalAssumption:
    return ExternalAssumption.from_mapping({
        "assumption_id": name, "kind": "library_behavior", "statement": statement, "guarantor": "library",
        "guarantor_detail": "log.cpp", "formal_role": "hypothesis" if formal else "ambient", "lean_expr": formal,
        "origin": "model", "source_refs": ["src/log.cpp:1-9"],
        "describes": [{"kind": "library", "subject": "log", "sha256": "a" * 64}]})


def test_calls_with_other_arguments_get_the_same_statement_under_their_own_id(udp_model):
    log = assumption("external:log", "It only prints.", "returns; requires terminated(arg1)")
    stated = [log, assumption("OBJECT-A", "The object is live.")]
    generated = [assumption(name, "not modeled") for name in (
        "external:log", "external:log/0123456789", "external:stop/0123456789", "arguments:log/0123456789", "OBJECT-A/1")]

    rows = udp_model.other_types(stated, generated)

    assert [ExternalAssumption.from_mapping(row) for row in rows] == [
        replace(log, assumption_id="external:log/0123456789")]
