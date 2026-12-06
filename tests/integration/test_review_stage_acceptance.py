"""Each collected producer node is exactly one bounded application phase."""
from __future__ import annotations

import os

import pytest

from appsec_review.acceptance.staging import STAGE_ENVIRONMENT
from tests.acceptance_review_stages import VARIANTS, produce


def _run_stage(phase: str, variant: str) -> None:
    if not os.environ.get(STAGE_ENVIRONMENT):
        pytest.skip(f"requires supervised acceptance stage context ({STAGE_ENVIRONMENT})")
    produce(phase, variant)


@pytest.mark.parametrize("variant", list(VARIANTS))
def test_prepare_stage(variant):
    _run_stage("prepare", variant)


@pytest.mark.parametrize("variant", list(VARIANTS))
def test_review_stage(variant):
    _run_stage("review", variant)


@pytest.mark.parametrize("variant", ["ci-positive", "ci-benign", "ci-blocked"])
def test_gate_stage(variant):
    _run_stage("gate", variant)


@pytest.mark.parametrize("variant", ["ci-positive", "ci-benign", "ci-blocked"])
def test_report_stage(variant):
    _run_stage("report", variant)


@pytest.mark.parametrize("variant", ["native-positive"])
def test_poc_stage(variant):
    _run_stage("poc", variant)
