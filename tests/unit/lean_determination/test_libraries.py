"""Shared descriptions of third-party code, and how a contract that names them gets its copy."""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import replace
from typing import Any

import pytest

from appsec_review.lean.determination import vocabulary as V
from appsec_review.lean.determination.component import ComponentContract, ExternalAssumption
from appsec_review.lean.determination.describing import expand, pin_descriptions
from appsec_review.lean.determination.identity import Cost, Dependency, DocumentRef, FileRef
from appsec_review.lean.determination.libraries import (
    BundledLibrary,
    LibraryDescriptions,
    LibraryFunction,
    LibraryQuestion,
    LibrarySymbol,
    LibraryTerms,
    LibraryType,
    LibraryUse,
    QuestionParameter,
    StandIn,
    TypeSize,
)
from appsec_review.lean.determination.model import (
    Contradiction,
    DescriptionTests,
    LinkedLibrary,
    ModelManifest,
    NativeBuild,
    Package,
    ReplacedCalls,
)
from tests.unit.lean_determination.examples import PATH, Target, closed, sha, tool

KIND = LibraryQuestion("kind", (QuestionParameter("o", "json"),), None, ("null", "text", "other"), "What o holds.")
HAS = LibraryQuestion("has", (QuestionParameter("o", "json"), QuestionParameter("key", "text")), V.AnswerKind.TRUTH, None,
                      "Whether o has a member with this name. Then kind of o is other.")
SIZE = LibraryQuestion("size_of", (QuestionParameter("o", "json"),), V.AnswerKind.NUMBER, None, "The number of members.")
CONTAINS = LibraryFunction("contains", (LibrarySymbol("json_contains_a", "i1 (ptr, ptr)"),
                                        LibrarySymbol("json_contains_b", "i1 (ptr, ptr, ...)")), "It says whether the member exists.",
                           "returns; requires terminated(key); ensures result = has(o, key)", "api/contains")
JSON = LibraryDescriptions(
    "nlohmann-json-3.11.3", "https://json.nlohmann.me", V.AuthorKind.MODEL, (FileRef("nlohmann/json.hpp", sha("json.hpp")),),
    LibraryTerms("nlohmann-json", "3.11.3", (LibraryType("json", "nlohmann::json", V.TypeForm.OBJECT, "A JSON value."),),
                 (KIND, HAS, SIZE), StandIn("lean/Json.lean", sha("stand-in"), "Json.possible")),
    (CONTAINS, LibraryFunction("at", (LibrarySymbol("json_at", "{ptr, i8} (ptr)"),), "It returns the member.", "returns or ends", "api/at",
                              True)))
USE = LibraryUse(JSON.library_id, JSON.identity_sha256, (TypeSize("json", 136, 8),))


def described(**changes: Any) -> ComponentContract:
    return closed(expand(replace(Target().contract, libraries=(USE,), **changes), {JSON.library_id: JSON}))


def generated(assumption_id: str, pin: str, compiled: str = "i1 (ptr, ptr)", more: str = "") -> ExternalAssumption:
    text = f"{assumption_id.split(':')[1]}, compiled as {compiled}, is not modeled.{more}"
    return ExternalAssumption(assumption_id, V.AssumptionKind.LIBRARY_BEHAVIOR, text, V.Guarantor.LIBRARY,
                              "json", V.FormalRole.AMBIENT, None, V.AuthorKind.DETERMINISTIC, (),
                              (Dependency(V.DependencyKind.LIBRARY, assumption_id.split(":")[1], sha(pin)),))


def test_a_contract_gets_a_copy_of_every_description_and_the_words_it_uses():
    contract = described()
    rows = {row.assumption_id: row for row in contract.assumptions if row.library}
    assert sorted(rows) == ["external:json_at", "external:json_contains_a", "external:json_contains_b"]
    assert rows["external:json_at"].ends_by_exception and not rows["external:json_contains_a"].ends_by_exception
    assert rows["external:json_contains_a"].library.sha256 == rows["external:json_contains_b"].library.sha256
    assert contract.libraries[0].terms == JSON.terms


@pytest.mark.parametrize(("files", "changes", "text"), [
    ({}, {}, "no usable file"),
    ({JSON.library_id: replace(JSON, documentation="elsewhere")}, {}, "its file is now"),
    ({JSON.library_id: JSON}, {"assumptions": (*Target().contract.assumptions, generated("external:json_at", "x"))},
     "so does the contract"),
    ({JSON.library_id: JSON}, {"libraries": (replace(USE, sizes=(TypeSize("map", 48, 8),)),)}, "has no types"),
], ids=["missing", "changed", "described-twice", "unknown-size"])
def test_a_description_that_does_not_fit_the_contract_is_refused(files, changes, text):
    with pytest.raises(ValueError, match=text):
        expand(replace(Target().contract, **{"libraries": (USE,), **changes}), files)


@pytest.mark.parametrize("name, change", [
    ("json_contains_a", {"lean_expr": "returns; ensures False"}), ("json_contains_a", {"statement": "It never fails."}),
    ("json_at", {"ends_by_exception": False}), ("json_contains_a", {"source_refs": ("a blog",)}),
], ids=["expression", "statement", "exception", "source"])
def test_a_copied_description_cannot_say_something_else(name, change):
    contract = described()
    rows = tuple(replace(row, **change) if row.assumption_id == f"external:{name}" else row
                 for row in contract.assumptions)
    with pytest.raises(ValueError, match="is not what nlohmann-json-3.11.3 says"):
        ComponentContract.from_mapping(replace(contract, assumptions=rows).to_dict())


def test_only_a_description_that_lets_the_program_end_can_leave_out_exceptions():
    contract, wrong = described(), "returns; ensures True"
    entries = tuple(replace(row, lean_expr=wrong) for row in JSON.functions)
    with pytest.raises(ValueError, match="starts with returns or ends"):
        LibraryDescriptions.from_mapping(replace(JSON, functions=entries).to_dict())
    rows = tuple(replace(row, lean_expr=wrong) for row in contract.assumptions)
    with pytest.raises(ValueError, match="must start with returns or ends"):
        ComponentContract.from_mapping(replace(contract, assumptions=rows).to_dict())


@pytest.mark.parametrize(("change", "same"), [
    (lambda terms: replace(terms, questions=(KIND, HAS, replace(SIZE, meaning="Members, not bytes."))), True),
    (lambda terms: replace(terms, questions=(replace(KIND, meaning="Its type."), HAS, SIZE)), False),
    (lambda terms: replace(terms, types=(replace(terms.types[0], cxx="json_t"),)), False),
    (lambda terms: replace(terms, version="3.12.0"), False),
], ids=["unused-question", "question-in-a-meaning", "type-of-a-parameter", "version"])
def test_a_judgement_covers_exactly_the_words_that_the_description_uses(
        change: Callable[[LibraryTerms], LibraryTerms], same: bool):
    def digest(terms: LibraryTerms) -> str:
        return terms.entry_sha256("contains", CONTAINS.statement, CONTAINS.lean_expr, CONTAINS.documentation, False)

    assert (digest(change(JSON.terms)) == digest(JSON.terms)) is same


MORE = " It takes 2 fixed arguments and then a variable number of others."


def test_a_description_is_pinned_to_the_code_that_is_called_and_dropped_when_nothing_calls_it():
    contract, other = described(), "external:json_contains_b/0123456789"
    manifest = replace(Target().manifest, generated_assumptions=(
        generated("external:json_contains_b", "first", "i1 (ptr, ptr, {ptr, i8}, i32)", MORE),
        generated(other, "second", "i1 (ptr, ptr)", MORE)))
    rows = {row.assumption_id: row for row in pin_descriptions(contract, manifest).assumptions}
    assert sorted(rows) == ["caller-length", "external:json_contains_b", other]
    assert [rows[name].describes[0].sha256 for name in ("external:json_contains_b", other)] == [
        sha("first"), sha("second")]


@pytest.mark.parametrize("row", [
    generated("external:json_at", "x", "ptr (ptr)"), generated("external:json_contains_b", "x"),
    generated("external:json_contains_a", "x", "i1 (ptr, ptr, i32)", MORE),
    generated("external:json_contains_b", "x", "i1 (ptr, {ptr, ptr}, i32)", MORE)],
    ids=["result", "no-variable-arguments", "variable-arguments", "struct"])
def test_a_description_of_another_compiled_type_is_refused(row: ExternalAssumption):
    with pytest.raises(ValueError, match="but the build calls it as"):
        pin_descriptions(described(), replace(Target().manifest, generated_assumptions=(row,)))


@pytest.mark.parametrize(("change", "text"), [
    ({"functions": (CONTAINS, replace(CONTAINS, entry_id="again"))}, "more than once"),
    ({"terms": replace(JSON.terms, questions=(replace(HAS, parameters=(QuestionParameter("o", "xml"),)),))},
     "unknown types"),
    ({"terms": replace(JSON.terms, questions=(KIND, replace(HAS, result=None)))}, "either result or values"),
    ({"terms": replace(JSON.terms, questions=(replace(KIND, name="json"),))}, "name of another one"),
    ({"terms": replace(JSON.terms, questions=(replace(KIND, name="text"),))}, "name of another one"),
], ids=["symbol-twice", "unknown-type", "no-answer", "name-twice", "built-in-name"])
def test_a_library_file_that_cannot_be_read_one_way_is_refused(change, text):
    with pytest.raises(ValueError, match=text):
        LibraryDescriptions.from_mapping(replace(JSON, **change).to_dict())


def test_a_library_file_reads_back_and_its_proof_depends_on_the_sizes_of_the_build():
    assert closed(JSON) == JSON
    assert USE.stand_in_sha256 != replace(USE, sizes=(TypeSize("json", 16, 8),)).stand_in_sha256


def test_a_contract_does_not_decide_about_third_party_code_but_about_what_the_project_changed_in_it():
    folder = PATH.rsplit("/", 1)[0]
    copy = BundledLibrary("zlib", "1.2.11", folder, ("the release of 1.2.11",), ())
    contract = Target().contract
    with pytest.raises(ValueError, match="belongs to zlib 1.2.11"):
        ComponentContract.from_mapping(replace(contract, bundled=(copy,)).to_dict())
    changed = replace(copy, changed=tuple(row.qualified_name for row in contract.functions))
    assert closed(replace(contract, bundled=(changed,))).bundled == (changed,)
    with pytest.raises(ValueError, match="overlap"):
        ComponentContract.from_mapping(replace(
            contract, bundled=(changed, replace(changed, path=f"{folder}/inner"))).to_dict())


def test_a_manifest_says_which_library_file_a_function_comes_from():
    zlib = LinkedLibrary("/usr/lib/libz.so.1", sha("libz"), Package("zlib1g", "1:1.3", "pkg:deb/ubuntu/zlib1g@1.3"),
                         ("uncompress",))
    manifest = closed(replace(Target().manifest, linked_libraries=(zlib,)))
    assert manifest.linked_libraries == (zlib,)
    with pytest.raises(ValueError, match="more than one file"):
        ModelManifest.from_mapping(replace(manifest, linked_libraries=(zlib, replace(zlib, file="/lib/z.so"))).to_dict())


def test_calls_that_were_not_run_never_count_as_tests_of_a_description():
    build = NativeBuild(tool("clang"), (), "native-image", sha("binary"))
    ran = closed(DescriptionTests("tests", Target().snapshot, DocumentRef("external:json_at", sha("json_at")), build,
                                  "random", 7, 40, 2, (), None, sha("transcript"), Cost(container_ms=5)))
    seen = Contradiction("parse", "p = 00 01", 3, "result = has(o, key)", "result = 0")
    assert ran.passed and not closed(replace(ran, contradictions=(seen,))).passed
    assert "undecided" not in ran.to_dict()
    assert closed(replace(ran, undecided=9)).passed and not closed(replace(ran, checked=0, undecided=9)).passed
    skipped = replace(ran, native_build=None, generator=None, seed=None, checked=0, not_covered=0,
                      not_run="It opens a connection.", transcript_sha256=None)
    assert not closed(skipped).passed
    with pytest.raises(ValueError, match="have no calls"):
        DescriptionTests.from_mapping(replace(skipped, checked=1).to_dict())


def test_a_tested_function_says_which_calls_were_answered_for_it():
    record = next(iter(Target().state.correspondences.values()))
    row = ReplacedCalls("json_at", "external:json_at", 90, 10)
    assert closed(replace(record, tested=replace(record.tested, replaced=(row,)))).tested.replaced == (row,)
    with pytest.raises(ValueError, match="no assumption describes"):
        type(record).from_mapping(replace(record, tested=replace(
            record.tested, replaced=(replace(row, assumption_id=None),))).to_dict())
