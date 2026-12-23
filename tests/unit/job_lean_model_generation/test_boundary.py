"""Which compiled functions a contract leaves to an assumption, and which it is told it could."""
from __future__ import annotations

from collections.abc import Collection, Mapping
from pathlib import Path
from typing import Any

import pytest

from appsec_review.lean.determination.component import ComponentContract
from appsec_review.lean.determination.inventory import CallGraph
from appsec_review.lean.determination.model import BoundaryFunction, ModelManifest, check_manifest
from appsec_review.lean.determination.vocabulary import BoundarySource
from appsec_review.lean.extract.boundary import bounded_program, missing_assumptions, with_boundary
from appsec_review.lean.extract.inventory import Origins, Program
from appsec_review.lean.extract.manifest import ManifestError, Toolchain, build_manifest
from tests.unit.job_lean_model_generation import fakes
from tests.unit.lean_determination.examples import closed

LONG = "x" * 300


class Code:
    """A compiled project and a contract for some of its functions."""

    def __init__(self, folder: Path, files: Mapping[str, str], entries: Collection[str]) -> None:
        self.folder = folder
        self.program, self.graph = fakes.compiled(folder, files)
        self.draft = fakes.draft(self.graph, entries)

    def contract(self, *described: str) -> ComponentContract:
        return ComponentContract.from_mapping(fakes.describing(self.draft, *described))

    def manifest(self, contract: ComponentContract, extra: Collection[str] = (), advice: bool = True) -> ModelManifest:
        program = bounded_program(contract, self.program, extra)
        missing = missing_assumptions(contract, program, self.graph) if advice else {}
        return self.built(contract, program, missing)

    def built(self, contract: ComponentContract, program: Program, missing: Any = None) -> ModelManifest:
        chain = Toolchain(fakes.LEAN, fakes.LEAN, fakes.IMAGE)
        origins = Origins(program.capture.source_root, {"/": fakes.IMAGE})
        return build_manifest(program, self.graph, contract, chain, origins, "manifest:packets",
                              missing_assumptions=missing).manifest

    def suggested(self, *described: str) -> dict[str, list[str]]:
        contract = self.contract(*described)
        found = missing_assumptions(contract, bounded_program(contract, self.program), self.graph)
        return {name.split(":")[0]: [row.assumption_id for row in rows] for name, rows in found.items()}


def modeled(manifest: ModelManifest) -> dict[str, bool]:
    return {str(row.linkage_name): row.modeled for row in manifest.functions}


def test_the_contract_decides_and_the_setting_only_adds(tmp_path: Path) -> None:
    code = Code(tmp_path, {"a.c": "low and 1\nhigh and 2\nnext call low high puts\n"}, ("next",))

    assert modeled(code.manifest(code.contract())) == {"next": True, "low": True, "high": True}
    manifest = code.manifest(code.contract("low", "puts"), extra=("low", "high"))

    assert modeled(manifest) == {"next": True}
    assert manifest.boundary_functions == (BoundaryFunction("high", BoundarySource.SETTING),
                                           BoundaryFunction("low", BoundarySource.CONTRACT)), "the build lacks puts"
    assert check_manifest(manifest, code.contract("low", "puts")) == ()
    assert closed(manifest) == manifest, "read back through the published schema"


def test_a_boundary_leaves_constants_readable(tmp_path: Path) -> None:
    code = Code(tmp_path, {"a.c": "low and 1\nlimit read table\nnext call limit low\n"}, ("next",))
    assert modeled(code.manifest(code.contract("low"))) == {"next": True, "limit": True}


def test_a_manifest_without_boundary_functions_does_not_mention_them(tmp_path: Path) -> None:
    code = Code(tmp_path, {"a.c": "print call puts\n"}, ("print",))
    assert "boundary_functions" not in code.manifest(code.contract("puts")).to_dict()


@pytest.mark.parametrize("described", [LONG, "low/0123456789"], ids=["hashed", "typed"])
def test_the_id_of_the_generated_assumption_is_the_one_that_counts(tmp_path: Path, described: str) -> None:
    symbol = described.split("/")[0]
    code = Code(tmp_path, {"a.c": f"{symbol} and 1\nnext call {symbol}\n"}, ("next",))
    generated = {row.assumption_id for row in code.manifest(code.contract(), extra=(symbol,)).generated_assumptions}
    own, = {row for row in generated if row.startswith("external:")}
    name = described.replace(symbol, own.removeprefix("external:"))

    assert modeled(code.manifest(code.contract(name))) == {"next": True}


@pytest.mark.parametrize("described, extra", [("low", ()), ("near", ()), ("puts", ("low",)), ("puts", ("near",))],
                         ids=["contract", "contract-alias", "setting", "setting-alias"])
def test_an_assumption_never_replaces_a_function_of_the_contract(
        tmp_path: Path, described: str, extra: tuple[str, ...]) -> None:
    code = Code(tmp_path, {"a.c": "low and 1\nnear alias low\nnext call near\n"}, ("low", "next"))
    with pytest.raises(ManifestError, match=r"low:\S* is a function of the contract"):
        code.manifest(code.contract(described), extra)


def test_a_function_only_its_own_file_can_call_is_not_the_one_described(tmp_path: Path) -> None:
    code = Code(tmp_path, {"a.c": "local low and 1\nnext call low\n", "b.c": "low and 2\nfar call low\n"}, ("next", "far"))
    manifest = code.manifest(code.contract("low"))

    rows = {row.linkage_name: row for row in manifest.functions}
    assert set(rows) == {"next", "low", "far"} and rows["next"].callees == (rows["low"].function_id,)
    assert "external:low" in rows["far"].assumption_ids and "external:low" not in rows["next"].assumption_ids


def test_reading_the_code_without_the_contracts_boundary_is_refused(tmp_path: Path) -> None:
    code = Code(tmp_path, {"a.c": "low and 1\nnext call low\n"}, ("next",))
    with pytest.raises(ManifestError, match="they are modeled: low"):
        code.built(code.contract("low"), code.program)


def test_an_unknown_boundary_function_is_refused(tmp_path: Path) -> None:
    code = Code(tmp_path, {"a.c": "low and 1\nlocal deep and 1\nnext call low deep\n"}, ("next",))
    with pytest.raises(ManifestError, match="no such functions that other files can call: deep, lwo"):
        code.manifest(code.contract(), extra=("lwo", "deep"))


def test_the_program_with_a_boundary_leaves_the_first_one_as_it_was(tmp_path: Path) -> None:
    code = Code(tmp_path, {"a.c": "low and 1\nnext call low\n"}, ("next",))
    other = with_boundary(code.program, ("low",))

    assert other is not code.program and with_boundary(other, ("low",)) is other
    assert not code.program.project.boundary and other.project.boundary == {"low"}
    assert modeled(code.manifest(code.contract())) == {"next": True, "low": True}


@pytest.mark.parametrize("text, entries, expected", [
    ("unzip call inner\ninner asm\nnext call unzip\n", ("next",), {"next": ["external:unzip"]}),
    ("unzip asm\nlocal mine call unzip\nnext call mine\n", ("next",), {"next": ["external:unzip"]}),
    ("unzip asm\nmine call unzip\nnext call mine\n", ("next", "mine"),
     {"next": ["external:unzip"], "mine": ["external:unzip"]}),
    ("unzip asm\nhash asm\nnext call unzip hash\n", ("next",), {"next": ["external:hash", "external:unzip"]}),
    ("unzip asm\nmine asm\nnext call unzip mine\n", ("next", "mine"), {}),
    ("local unzip asm\nnext call unzip\n", ("next",), {}),
    ("low and 1\nnext call low\n", ("next",), {}),
], ids=["first-outside", "through-local", "through-contract", "two", "own-reason", "only-local", "modeled"])
def test_suggestions_name_the_first_function_outside_the_contract(
        tmp_path: Path, text: str, entries: tuple[str, ...], expected: dict[str, list[str]]) -> None:
    assert Code(tmp_path, {"a.c": text}, entries).suggested() == expected


def test_following_a_suggestion_gives_the_model_it_promised(tmp_path: Path) -> None:
    code = Code(tmp_path, {"a.c": "unzip asm\nhash asm\nnext call unzip hash\n"}, ("next",))
    row = next(row for row in code.manifest(code.contract()).functions if row.linkage_name == "next")

    assert not row.modeled and str(row.not_modeled_detail).endswith(
        "Only functions outside this contract stop it. With the assumptions external:hash (a.c) and "
        "external:unzip (a.c), it would have a model.")
    assert code.suggested("unzip") == {"next": ["external:hash"]}
    assert modeled(code.manifest(code.contract("unzip", "hash"))) == {"next": True}


def test_several_different_definitions_of_one_name_can_be_described(tmp_path: Path) -> None:
    code = Code(tmp_path, {"a.c": "low and 1\n", "b.c": "low and 2\n", "c.c": "next call low\n"}, ("next",))

    assert code.suggested() == {"next": ["external:low"]}
    assert modeled(code.manifest(code.contract("low"))) == {"next": True}
