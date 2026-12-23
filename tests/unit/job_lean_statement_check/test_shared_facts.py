"""A fact that functions of two contracts keep is asked about in both, with the functions of both."""
from __future__ import annotations

import argparse
import json
from pathlib import Path

import pytest

from appsec_review.jobs import artifacts as A
from appsec_review.jobs.job_lean_statement_check.questions import Component, Questions, questions_about, questions_for
from appsec_review.lean.determination import dependencies
from appsec_review.lean.determination.dependencies import Grounds, ground_questions
from appsec_review.lean.determination.proposition import FrozenProposition
from appsec_review.lean.statement_check_cli import add_parser, check_statements
from tests.unit.job_lean_statement_check import test_job
from tests.unit.job_lean_statement_check.scene import (
    BUFFER_SOURCE, code_of, configuration, finding, shared_target, write_source,
)
from tests.unit.job_lean_statement_check.test_job import Published, inputs, run
from tests.unit.lean_determination.examples import Target, freeze


def asked(scene: Target, root: Path, *frozen: FrozenProposition) -> dict[str, Questions]:
    claim = finding()
    return questions_for([Component(code_of(scene, root), frozen), Component(code_of(scene.beside[0], root))],
                         {claim.claim_id: claim})


def test_everything_a_decision_waits_for_in_another_contract_is_asked(tmp_path: Path) -> None:
    scene = shared_target()
    frozen = freeze(scene, finding())
    found = asked(scene, tmp_path, frozen)
    (part,) = Grounds.of(frozen, scene.state).parts
    awaited = {"packet": dependencies.questions(finding(), frozen, scene.state), "buffers": ground_questions(part.ground, part.state)}
    for name, rows in found.items():
        assert rows.unasked == ()
        assert {(row.subject, row.subject_sha256) for row in rows.tasks} == {
            (kind, digest) for kind, _, digest in awaited[name]}
    assert "buffer-count" in {row.subject_id for row in found["buffers"].tasks}


def test_the_functions_of_every_contract_that_keeps_the_fact_are_shown(tmp_path: Path) -> None:
    scene = shared_target()
    for rows in asked(scene, tmp_path, freeze(scene, finding())).values():
        (fact,) = (row.request for row in rows.tasks if row.subject_id == "buffer-count")
        shown = "\n".join(row.text for row in fact.excerpts)
        for text in ("int parse(", "int serve(", "Buffer::Buffer()", "Buffer::add()", "Buffer::~Buffer()", "void fill("):
            assert text in shown


def test_a_contract_that_no_statement_rests_on_gets_no_questions(tmp_path: Path) -> None:
    found = asked(shared_target(), tmp_path)
    assert {name: (rows.tasks, rows.unasked) for name, rows in found.items()} == {"packet": ((), ()), "buffers": ((), ())}


def test_without_the_other_contract_the_fact_is_reported_as_not_asked(tmp_path: Path) -> None:
    scene, claim = shared_target(), finding()
    found = questions_about(code_of(scene, tmp_path), {claim.claim_id: claim}, [freeze(scene, claim)])
    (missing,) = found.unasked
    assert (missing.subject, "buffers" in missing.reason) == ("buffer-count", True)


def published(scene: Target) -> Published:
    parts = (scene, scene.beside[0])
    return {**inputs([freeze(scene, test_job.FINDINGS[0])]),
            A.LEAN_COMPONENT_CONTRACT: {
                f"{row.component}/component-contract.json": row.contract.to_dict() for row in parts},
            A.LEAN_MODEL_MANIFEST: {f"{row.component}/model-manifest.json": row.manifest.to_dict() for row in parts},
            A.LEAN_SNAPSHOT_INVENTORY: {"release/snapshot-inventory.json": scene.graph.inventory.to_dict()}}


def test_the_job_and_the_command_ask_the_same_about_both_contracts(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(test_job, "write_source", lambda root: write_source(root, BUFFER_SOURCE))
    done = run(tmp_path, published(shared_target()))
    assert done.unit["terminal_status"] == "SUCCEEDED" and done.unit["gaps"] == []
    assert {row.contract.id for row in done.items} == {"packet", "buffers"}

    options = ["--source", str(tmp_path / "source"), "--output", str(tmp_path / "command"), "--requests-only"]
    for name, artifact in (("claims", A.LEAN_CLAIM_SET), ("inventory", A.LEAN_SNAPSHOT_INVENTORY),
                           ("statement", A.LEAN_FROZEN_PROPOSITION)):
        for row in done.context.inputs(artifact):
            options += [f"--{name}", str(row.path)]
    files = [{row.path.parent.name: str(row.path) for row in done.context.inputs(artifact)}
             for artifact in (A.LEAN_COMPONENT_CONTRACT, A.LEAN_MODEL_MANIFEST)]
    contract, manifest = (row["packet"] for row in files)
    options += ["--contract", contract, "--manifest", manifest, "--also", *(row["buffers"] for row in files)]
    parser = argparse.ArgumentParser()
    add_parser(parser.add_subparsers())
    check_statements(parser.parse_args(["lean", "check-statement", *options]), configuration)
    by_command = {row.name: json.loads(row.read_bytes())
                  for row in (tmp_path / "command" / A.LEAN_STATEMENT_CHECK_REQUEST.name).glob("*.json")}
    assert done.documents(A.LEAN_STATEMENT_CHECK_REQUEST) == by_command
    assert sum("Buffer::add()" in json.dumps(row["excerpts"]) and row["subject"] == "assumption"
               for row in by_command.values()) >= 2
