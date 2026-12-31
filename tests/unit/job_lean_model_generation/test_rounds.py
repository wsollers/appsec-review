"""The items of a round, one for each model and assumption."""
from __future__ import annotations

from pathlib import Path

import pytest

from appsec_review.jobs.job_lean_model_generation.rounds import round_items
from appsec_review.lean.determination.identity import Document, DocumentRef
from appsec_review.lean.determination.vocabulary import ItemKind
from appsec_review.lean.extract.boundary import bounded_program
from appsec_review.lean.extract.inventory import Origins
from appsec_review.lean.extract.manifest import Toolchain, build_manifest
from tests.unit.job_lean_model_generation import fakes
from tests.unit.job_lean_model_generation.test_boundary import Code


def test_a_manifest_is_not_hashed_again_for_each_item(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    code = Code(tmp_path, {"a.c": "low and 1\nhigh and 2\nnext call low high puts\n"}, ("next",))
    contract = code.contract("puts")
    program = bounded_program(contract, code.program)
    manifest = build_manifest(program, code.graph, contract, Toolchain(fakes.LEAN, fakes.LEAN, fakes.IMAGE),
                              Origins(program.capture.source_root, {"/": fakes.IMAGE}), "manifest:packets").manifest
    written, generated = contract.ref, manifest.ref
    hashed: list[str] = []
    of = DocumentRef.of

    def counted(record_id: str, document: Document) -> DocumentRef:
        hashed.append(record_id)
        return of(record_id, document)

    monkeypatch.setattr(DocumentRef, "of", counted)
    items = round_items(contract, manifest)

    own = {row.assumption_id for row in contract.assumptions}
    assert own and {row.subject: row.current for row in items if row.kind is ItemKind.MODEL} == {
        row.function_id: generated for row in manifest.functions}
    assert {row.subject: row.current for row in items if row.kind is ItemKind.ASSUMPTION} == {
        **{row.assumption_id: generated for row in manifest.generated_assumptions}, **dict.fromkeys(own, written)}
    assert sorted(hashed) == sorted((contract.contract_id, manifest.manifest_id))
