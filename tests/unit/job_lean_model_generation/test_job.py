"""What the job publishes, with a real translator and a compiler and a Lean that need no container."""
from __future__ import annotations

from collections.abc import Callable, Collection, Mapping
from dataclasses import dataclass, replace
import hashlib
import json
import multiprocessing
from pathlib import Path
from typing import Any

import pytest

from appsec_review.config import load_config
from appsec_review.jobs.job_lean_model_generation import job as job_module
from appsec_review.jobs.job_lean_model_generation.alone import alone
from appsec_review.lean.determination._fields import plain
from appsec_review.lean.determination.answering import ContractChoice
from appsec_review.lean.determination.component import ComponentContract
from appsec_review.lean.determination.describing import LIBRARIES_DIR
from appsec_review.lean.determination.identity import OutsideSource
from appsec_review.lean.determination.libraries import (
    LibraryDescriptions,
    LibraryFunction,
    LibrarySymbol,
    LibraryTerms,
    LibraryType,
)
from appsec_review.lean.determination.model import LinkedLibrary, ModelManifest
from appsec_review.lean.determination.object_access import AccessWay, ObjectAccess
from appsec_review.lean.determination.thread_access import ThreadAccess
from appsec_review.lean.determination.vocabulary import AuthorKind, NotModeledReason, TypeForm
from appsec_review.lean.extract import library, object_access, returning
from appsec_review.lean.extract.object_access import Unfollowed
from appsec_review.lean.saved_capture import load_capture
from appsec_review.runtime.resume import ResumePlanner
from tests.unit.job_lean_model_generation import fakes
from tests.unit.job_lean_model_generation.fakes import FakeLean, FakeNative
from tests.unit.job_lean_model_generation.harness import Outcome, identity_of, run_job, save_round, scope_of
from tests.unit.lean_determination import examples

NAME = "packets"
A = "low and 1\nnext call low\nprint call puts\n"
FILES = {"a.c": A, "b.c": "other and 7\n"}
CALLS = {"a.c": "low and 1\nnext call low\n", "b.c": "other and 7\nlast call other\n"}
ENTRIES = ("low", "next", "print")
CHANGED_IMAGE = OutsideSource("build-image:2", hashlib.sha256(b"another image").hexdigest())
needs_fork = pytest.mark.skipif("fork" not in multiprocessing.get_all_start_methods(),
                                reason="limiting the time and memory of a process needs fork")


@dataclass
class Bench:
    """Runs of the job on small projects, in one folder of the test."""

    folder: Path
    monkeypatch: pytest.MonkeyPatch

    def contract(self, files: Mapping[str, str] = FILES, entries: Collection[str] = ENTRIES,
                 name: str = NAME) -> dict[str, Any]:
        return fakes.contract_for(self.folder / f"contract-{name}", files, entries, name)

    def run(self, contracts: Mapping[str, Any], files: Mapping[str, str] = FILES, settings: str = "", *,
            native: FakeNative | None = None, lean: Any = None, commit: str | None = fakes.COMMIT,
            scopes: Callable[[Path], Any] | None = None, topology: Mapping[str, Any] | None = None) -> Outcome:
        identity = identity_of(fakes.TARGET, commit, None if commit else "0" * 64)
        return run_job(self.folder, self.monkeypatch, identity, contracts,
                       scopes or fakes.scopes(files), lambda *_: native or FakeNative(), lean or fakes.lean(), settings,
                       topology)

    def resumed(self, outcome: Outcome) -> Any:
        """What a resume of the run decides about the job."""
        config = load_config(self.folder / "appsec-review.toml")
        return ResumePlanner(config, outcome.out.parents[4], (job_module.build_job(),), "none").plan(emit_event=False)[0]


@pytest.fixture
def bench(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Bench:
    monkeypatch.setattr(library, "LOCK", tmp_path / "lean.lock")
    return Bench(tmp_path, monkeypatch)


def manifest_of(outcome: Outcome, name: str = NAME) -> ModelManifest:
    return ModelManifest.from_mapping(outcome.read("lean_model_manifest", f"{name}/model-manifest.json"))


def functions_of(outcome: Outcome, name: str = NAME) -> dict[str, Any]:
    return {row.function_id.split(":")[0]: row for row in manifest_of(outcome, name).functions}


def files_of(folder: Path) -> dict[str, bytes]:
    return {str(path.relative_to(folder)): path.read_bytes() for path in sorted(folder.rglob("*")) if path.is_file()}


def by_name(dispositions: Mapping[str, str]) -> dict[str, str]:
    return {key.split(":")[0]: value for key, value in dispositions.items()}


def test_first_round_publishes_every_document_and_the_build_the_models_came_from(bench: Bench) -> None:
    got = bench.run({NAME: bench.contract()})

    assert got.result["terminal_status"] == "COMPLETED" and got.result["gaps"] == []
    assert all(row.modeled for row in functions_of(got).values())
    assert set(got.dispositions(NAME).values()) == {"generated"}
    assert got.has("lean_model_package") and got.has("lean_model_source_map") and got.has("lean_source_regions")
    assert not got.has("lean_object_access"), "no contract has a fact about an object"
    assert not got.has("lean_thread_access"), "no contract names a program"
    tool_io = got.out / "lean_model_generation_tool_io"
    assert list((tool_io / NAME / "lean" / "out").rglob("*.olean"))
    saved = load_capture(tool_io / fakes.PROFILE / "capture", got.out.parents[4])
    assert set(saved.capture.units) == set(FILES) and saved.image == fakes.IMAGE
    assert manifest_of(got).lean_toolchain == fakes.LEAN


def test_nested_calls_are_named_and_need_enough_stack(bench: Bench) -> None:
    files = {"a.c": "even call odd\nodd call even\nlow and 1\nstart call even\n"}
    got = bench.run({NAME: bench.contract(files, ("start", "low"))}, files)

    rows, said = functions_of(got), {a.assumption_id: a.statement for a in manifest_of(got).generated_assumptions}
    asked = {name: [said[a] for a in row.assumption_ids if a.startswith("model:nested-calls:")] for name, row in rows.items()}
    assert asked["low"] == [] and all(len(asked[name]) == 1 for name in ("start", "even", "odd"))
    assert asked["start"][0].startswith("While start runs, the thread has enough stack") and "even, odd" in asked["start"][0]
    assert [p.source_type for p in rows["start"].parameters if p.name == "fuel"] == [
        "limit on loop iterations and on how deep calls nest"]


@pytest.mark.parametrize("named", ["", "/bundle.json"], ids=["folder", "file"])
def test_unchanged_code_keeps_every_record_of_the_previous_round(bench: Bench, named: str) -> None:
    contract = bench.contract()
    first = bench.run({NAME: contract})
    settings = save_round(first, NAME, bench.folder).replace(f'"rounds/{NAME}"', f'"rounds/{NAME}{named}"')
    again = bench.run({NAME: contract}, settings=settings)

    assert set(again.dispositions(NAME).values()) == {"reused"}
    assert set(again.dispositions(NAME, "assumption").values()) == {"reused"}
    assert manifest_of(again).ref == manifest_of(first).ref


def test_an_edit_replaces_only_the_models_that_rest_on_it(bench: Bench) -> None:
    contract = bench.contract()
    settings = save_round(bench.run({NAME: contract}), NAME, bench.folder)
    got = bench.run({NAME: contract}, {**FILES, "a.c": A.replace("low and 1", "low and 3")}, settings, commit="b" * 40)

    assert by_name(got.dispositions(NAME)) == {"low": "regenerated", "next": "regenerated", "print": "reused"}


def test_describing_a_function_of_one_file_replaces_only_the_models_that_call_it(bench: Bench) -> None:
    files = {"a.c": "local low and 1\nnext call low\n", "b.c": "local low and 2\nlast call low\n"}
    contract = bench.contract(files, ("next", "last"))
    settings = save_round(bench.run({NAME: contract}, files), NAME, bench.folder)
    got = bench.run({NAME: fakes.describing(contract, "low@a.c")}, files, settings)

    assert {row.key: got.dispositions(NAME)[row.function_id] for row in manifest_of(got).functions} == {
        "next": "regenerated", "last": "reused", "low@b.c": "reused"}


def test_moved_code_keeps_its_model_and_the_contract_gets_the_new_lines(bench: Bench) -> None:
    contract = bench.contract()
    settings = save_round(bench.run({NAME: contract}), NAME, bench.folder)
    got = bench.run({NAME: contract}, {**FILES, "a.c": "\n\n" + A}, settings, commit="b" * 40)

    assert set(got.dispositions(NAME).values()) == {"reused"}
    rows = got.read("lean_component_contract", f"{NAME}/component-contract.json")["functions"]
    assert sorted(row["start_line"] for row in rows) == [3, 4, 5]


def test_a_changed_image_rechecks_only_the_assumptions_that_rest_on_it(bench: Bench) -> None:
    contract = bench.contract()
    settings = save_round(bench.run({NAME: contract}), NAME, bench.folder)
    got = bench.run({NAME: contract}, settings=settings, native=FakeNative(CHANGED_IMAGE))

    said = got.dispositions(NAME, "assumption")
    assert said["external:puts"] == "regenerated", "its text names the image"
    assert said["model:front-end-ir"] == "invalidated"
    assert said["model:stack-depth"] == "reused"
    assert {row for name, row in said.items() if name.startswith("model:one-thread:")} == {"reused"}
    assert set(got.dispositions(NAME).values()) == {"reused"}


def test_an_added_function_is_new_and_a_deleted_one_is_retired(bench: Bench) -> None:
    before = bench.contract(entries=("low", "next"))
    settings = save_round(bench.run({NAME: before}), NAME, bench.folder)
    files = {**FILES, "a.c": "low and 1\nextra and 2\n"}
    after = fakes.contract_for(bench.folder / "after", files, ("low", "extra"))
    got = bench.run({NAME: after}, files, settings, commit="b" * 40)

    assert by_name(got.dispositions(NAME)) == {"low": "reused", "next": "retired", "extra": "generated"}


def test_a_contract_assumption_about_a_library_is_unchanged_while_the_library_is(bench: Bench) -> None:
    contract = bench.contract()
    digests = {item.key: item.sha256 for row in manifest_of(bench.run({NAME: contract})).generated_assumptions
               for item in row.describes}
    contract["assumptions"] = [{
        "assumption_id": "puts-returns", "kind": "library_behavior", "statement": "puts returns.",
        "guarantor": "library", "guarantor_detail": "the C library", "formal_role": "hypothesis", "lean_expr": "True",
        "origin": "model", "source_refs": ["a.c print"],
        "describes": [{"kind": "library", "subject": "puts", "sha256": digests["library", "puts"]}]}]
    ComponentContract.from_mapping(contract)

    assert bench.run({NAME: contract}).component(NAME)["changed_assumptions"] == []
    moved = bench.run({NAME: contract}, native=FakeNative(CHANGED_IMAGE))
    assert moved.component(NAME)["changed_assumptions"] == ["puts-returns"]
    published = moved.read("lean_component_contract", f"{NAME}/component-contract.json")["assumptions"]
    assert published[0]["describes"][0]["sha256"] == CHANGED_IMAGE.sha256


SENDS = {"a.c": "send call pass\npass call sendto\nnext call send\n", "b.c": "other call recv\n"}


def sending(bench: Bench, *names: str, files: Mapping[str, str] = SENDS) -> dict[str, Any]:
    """A contract that describes ``send`` and names library functions behind it."""
    contract = fakes.describing(bench.contract(files, ("next",)), "send")
    contract["assumptions"][-1]["describes"] = [
        {"kind": "function_closure", "subject": "send", "sha256": None},
        *({"kind": "library", "subject": name, "sha256": None} for name in names)]
    return contract


def pins_of(got: Outcome) -> dict[str, str | None]:
    rows = got.read("lean_component_contract", f"{NAME}/component-contract.json")["assumptions"]
    return {item["subject"]: item["sha256"] for item in rows[-1]["describes"]}


def test_a_library_function_behind_a_described_one_is_pinned_to_its_library_file(bench: Bench) -> None:
    libc = LinkedLibrary("lib/libc.so.6", "c" * 64, None, ("recv", "sendto"))
    got = bench.run({NAME: sending(bench, "sendto")}, SENDS, native=FakeNative(files=(libc,)))
    published = ComponentContract.from_mapping(got.read("lean_component_contract", f"{NAME}/component-contract.json"))

    assert got.messages == "" and published.assumptions[-1].pinned and pins_of(got)["sendto"] == libc.sha256
    assert "library:sendto" not in {row.assumption_id for row in manifest_of(got).generated_assumptions}
    assert [row.symbols for row in manifest_of(got).linked_libraries] == [("sendto",)]

    settings = save_round(got, NAME, bench.folder)
    for image, file, disposition in ((CHANGED_IMAGE, libc, "reused"),
                                     (fakes.IMAGE, replace(libc, sha256="d" * 64), "invalidated")):
        later = bench.run({NAME: published.to_dict()}, SENDS, settings, native=FakeNative(image, files=(file,)))
        assert later.dispositions(NAME, "assumption")["external:send"] == disposition
        assert pins_of(later)["sendto"] == file.sha256


@pytest.mark.parametrize(("file", "image", "puts"), [
    pytest.param("c", "b", "reused", id="nothing-changed"),
    pytest.param("c", "e", "reused", id="only-the-image"),
    pytest.param("d", "e", "invalidated", id="the-library-file"),
    pytest.param(None, "b", "regenerated", id="no-longer-found"),
])
def test_what_is_assumed_of_a_library_counts_until_the_projects_own_library_file_changes(
    bench: Bench, file: str | None, image: str, puts: str,
) -> None:
    """The tool image is the same in every run."""
    contract = bench.contract()

    def run(file: str | None, image: str, settings: str = "") -> Outcome:
        def scopes(run_root: Path) -> Any:
            reason, found, unavailable = fakes.scopes(FILES)(run_root)
            receipt = {"image": {"image_tag": "project-build:local", "image_id": f"sha256:{image * 64}"}}
            return reason, [replace(scope, build_receipt=receipt) for scope in found], unavailable

        rows = (LinkedLibrary("lib/libc.so.6", file * 64, None, ("puts",)),) if file else ()
        return bench.run({NAME: contract}, settings=settings, native=FakeNative(files=rows), scopes=scopes)

    settings = save_round(run("c", "b"), NAME, bench.folder)
    got = run(file, image, settings)

    assert got.dispositions(NAME, "assumption")["external:puts"] == puts
    [row] = [row for row in manifest_of(got).generated_assumptions if row.assumption_id == "external:puts"]
    assert [pin.sha256 for pin in row.describes] == [(file or image) * 64]


def test_a_library_function_that_the_described_code_never_calls_is_named_in_a_gap(bench: Bench) -> None:
    got = bench.run({NAME: sending(bench, "sendto", "recv")}, SENDS)

    assert got.messages == (
        f"Component {NAME}: external:send names recv, but no call by that name is in the code that it describes. "
        "So nobody can check the description, and nothing that rests on it is decided.")
    assert pins_of(got)["sendto"] == fakes.IMAGE.sha256 and pins_of(got)["recv"] is None
    [row] = [row for row in manifest_of(got).boundary_functions if row.symbol == "send"]
    assert row.assumption_ids == ("external:send",)


def test_nothing_pins_a_library_function_that_an_unread_file_may_define(bench: Bench) -> None:
    got = bench.run({NAME: sending(bench, "sendto")}, {**SENDS, "b.c": "error: no such header\n"})

    assert pins_of(got)["sendto"] is None and "no such header" in got.messages and "by that name" not in got.messages


def test_a_contract_gets_the_descriptions_that_its_models_use_from_a_library_file(bench: Bench) -> None:
    shared = LibraryDescriptions(
        "libc-2.39", "https://www.gnu.org/software/libc/manual", AuthorKind.MODEL, (),
        LibraryTerms("C library", "2.39", (), (), None), tuple(
            LibraryFunction(name, (LibrarySymbol(name, compiled),), "It returns.", "returns", f"chapter 12, {name}")
            for name, compiled in (("puts", "i32 (i32)"), ("fopen", "ptr (ptr, ptr)"))))
    folder = bench.folder / LIBRARIES_DIR
    folder.mkdir(parents=True)
    (folder / "libc-2.39.json").write_text(json.dumps(shared.to_dict()), encoding="utf-8")
    contract = {**bench.contract(), "libraries": [{"library_id": "libc-2.39", "sha256": shared.identity_sha256, "sizes": []}]}
    got = bench.run({NAME: contract})

    published = ComponentContract.from_mapping(got.read("lean_component_contract", f"{NAME}/component-contract.json"))
    [row] = published.assumptions
    generated = {item.assumption_id: item for item in manifest_of(got).generated_assumptions}
    assert row.assumption_id == "external:puts" and row.library is not None and row.library.entry_id == "puts"
    assert row.describes == generated["external:puts"].describes and got.component(NAME)["changed_assumptions"] == []
    assert published.libraries[0].terms == shared.terms, "later jobs do not open the library file"

    def identity() -> str:
        return job_module.contracts_identity(None, got.out.parents[4], bench.folder)

    before = identity()
    (folder / "libc-2.39.json").write_text(json.dumps(replace(shared, documentation="the manual").to_dict()), encoding="utf-8")
    assert identity() != before
    assert "but its file is now" in bench.run({NAME: contract}).messages

    other = replace(shared, functions=(replace(shared.functions[0], symbols=(LibrarySymbol("puts", "i32 (ptr)"),)),))
    (folder / "libc-2.39.json").write_text(json.dumps(other.to_dict()), encoding="utf-8")
    contract["libraries"][0]["sha256"] = other.identity_sha256
    assert "but the build calls it as i32 (i32)" in bench.run({NAME: contract}).messages

    stream = LibraryType("stream", "lib::Stream", TypeForm.OBJECT, "An open stream.")
    with_type = replace(shared, terms=replace(shared.terms, types=(stream,)))
    for functions, said in ((with_type.functions, "stream: the build has no debug information about lib::Stream."),
                            (with_type.functions[1:], None)):
        described = replace(with_type, functions=functions)
        (folder / "libc-2.39.json").write_text(json.dumps(described.to_dict()), encoding="utf-8")
        contract["libraries"] = [{"library_id": "libc-2.39", "sha256": described.identity_sha256,
                                  "sizes": [{"type": "stream", "bytes": 8, "align": 8}]}]
        got = bench.run({NAME: contract})
        assert (got.component(NAME)["status"], said is None or said in got.messages) == ("failed" if said else "generated", True)


def test_a_function_that_cannot_be_translated_is_listed_and_the_job_completes(bench: Bench) -> None:
    files = {**FILES, "a.c": A + "wait asm\n"}
    got = bench.run({NAME: bench.contract(files, (*ENTRIES, "wait"))}, files)

    assert got.result["terminal_status"] == "COMPLETED_WITH_GAPS"
    [row] = got.component(NAME)["not_modeled"]
    assert row["function_id"].startswith("wait:") and row["reason"] == "unsupported_instruction"
    assert row["function_id"] in got.messages
    assert functions_of(got)["low"].modeled and not functions_of(got)["wait"].modeled


def test_a_model_that_lean_rejects_is_not_published_as_a_model(bench: Bench) -> None:
    got = bench.run({NAME: bench.contract()}, lean=fakes.lean(FakeLean(refuse=("namespace Model.a_c.print",))))

    rows = functions_of(got)
    assert not rows["print"].modeled and rows["low"].modeled and rows["next"].modeled
    assert not list((got.out / "lean_model_package").rglob("print.lean"))


def test_a_broken_support_library_fails_the_component(bench: Bench) -> None:
    got = bench.run({NAME: bench.contract()}, lean=fakes.lean(FakeLean(refuse=("namespace CxxModel",))))

    assert got.component(NAME)["status"] == "failed" and "support library" in got.messages
    assert not got.has("lean_model_manifest") and got.has("lean_snapshot_inventory")


def test_contracts_with_the_same_functions_compile_each_model_once(bench: Bench) -> None:
    contracts = {name: bench.contract(CALLS, entries, name)
                 for name, entries in ((NAME, ("low", "next")), ("second", ("next", "last", "other")))}
    alone = bench.run({"second": contracts["second"]}, CALLS)
    lean = FakeLean()
    got = bench.run(contracts, CALLS, lean=fakes.lean(lean))

    shared = {path.name for path in (got.out / "lean_model_package" / NAME).rglob("*.lean")} & {
        path.name for path in (got.out / "lean_model_package" / "second").rglob("*.lean")}
    assert any("low" in name for name in shared) and len(lean.compiled) == len(set(lean.compiled))
    for artifact in ("lean_model_package", "lean_model_manifest", "lean_model_source_map"):
        assert files_of(got.out / artifact / "second") == files_of(alone.out / artifact / "second")
    built, before = (files_of(row.out / "lean_model_generation_tool_io" / "second" / "lean" / "out") for row in (got, alone))
    assert built == before and built


def compiled_by(outcome: Outcome, sha256: str = "") -> str:
    """The setting with which a later run takes over what this one compiled."""
    index = outcome.out / "lean_model_generation_tool_io" / "compiled-models.json"
    return (f'previous_models = {{ path = "{index.parent}", '
            f'sha256 = "{sha256 or hashlib.sha256(index.read_bytes()).hexdigest()}" }}')


def test_a_later_run_compiles_only_the_models_that_changed(bench: Bench) -> None:
    contract, changed = bench.contract(CALLS, ("low", "next", "last")), {**CALLS, "a.c": CALLS["a.c"].replace("and 1", "and 3")}
    before = bench.run({NAME: contract}, CALLS)
    again, less = FakeLean(), FakeLean()
    same = bench.run({NAME: contract}, CALLS, compiled_by(before), lean=fakes.lean(again))
    third = bench.run({NAME: contract}, changed, compiled_by(same), lean=fakes.lean(less))
    alone = bench.run({NAME: contract}, changed)

    first = before.result["compiled_models"]
    index = hashlib.sha256((before.out / "lean_model_generation_tool_io" / "compiled-models.json").read_bytes()).hexdigest()
    assert first == {"compiled": first["compiled"], "reused": 0, "previous_unusable": None, "index_sha256": index}
    assert first["compiled"] > 3
    assert again.compiled == [] and same.result["compiled_models"] == {**first, "compiled": 0, "reused": first["compiled"]}
    assert {name.rsplit("/", 1)[-1] for name in less.compiled} == {"low", "next"}
    assert third.result["compiled_models"]["compiled"] == len(less.compiled)
    # Reuse changes nothing in what the run publishes.
    for artifact in ("lean_model_package", "lean_model_manifest", "lean_model_generation_tool_io/packets/lean/out"):
        assert files_of(third.out / artifact) == files_of(alone.out / artifact) != {}


@pytest.mark.parametrize("sha256, tool, reason", [
    ("0" * 64, fakes.LEAN, "its SHA-256 differs"), ("", replace(fakes.LEAN, sha256="b" * 64), "another Lean compiled them")],
    ids=["another list", "another image"])
def test_compiled_models_that_do_not_fit_are_made_again(bench: Bench, sha256: str, tool: Any, reason: str) -> None:
    contracts, lean = {NAME: bench.contract()}, FakeLean()
    before = bench.run(contracts)
    got = bench.run(contracts, settings=compiled_by(before, sha256), lean=fakes.lean(lean, tool))

    said = got.result["compiled_models"]
    assert said["compiled"] == len(lean.compiled) > 0 and said["reused"] == 0 and reason in said["previous_unusable"]
    assert got.component(NAME)["status"] == "generated" and got.messages == before.messages


def test_the_contract_and_the_setting_name_the_functions_left_to_an_assumption(bench: Bench) -> None:
    contract = fakes.describing(bench.contract(entries=("next", "last"), files=CALLS), "low")
    settings = f'boundary_functions = [{{ contract_id = "{NAME}", functions = ["other"] }}]'
    got = bench.run({NAME: contract}, CALLS, settings)

    assert set(functions_of(got)) == {"next", "last"} and got.messages == ""
    rows = got.component(NAME)["boundary_functions"]
    assert [(row["symbol"], row["source"], row["assumption_ids"], row["contradicted"]) for row in rows] == [
        ("low", "contract", ["external:low"], False), ("other", "setting", ["external:other"], False)]
    assert [(body["key"], body["source_path"], body["outside"]) for row in rows for body in row["bodies"]] == [
        ("low", "a.c", None), ("other", "b.c", None)]
    assert {row.symbol for row in manifest_of(got).boundary_functions} == {"low", "other"}
    assert set(functions_of(bench.run({NAME: contract}, CALLS))) == {"next", "last", "other"}


def test_the_code_that_alone_stops_a_model_is_reported_with_its_file(bench: Bench) -> None:
    files = {"a.c": "low asm\nnext call low\nwait asm\n"}
    got = bench.run({NAME: bench.contract(files, ("next", "wait"))}, files)

    rows = {row["function_id"].split(":")[0]: row for row in got.component(NAME)["not_modeled"]}
    assert rows["next"]["blocked_by"] == [{
        "symbol": "low", "assumption_id": "external:low", "name": "low",
        "bodies": [{"key": "low", "source_path": "a.c", "outside": None}]}]
    assert "low (a.c) is compiled from the target" in rows["next"]["detail"]
    assert rows["wait"]["blocked_by"] == [] and "outside its contract: low (a.c)" in got.messages


@pytest.mark.parametrize("code, expected", [
    ("unreachable", f"Component {NAME}: Contradiction: external:stop says that stop never returns, "
                    "but its compiled code can return. It gets to a point that the compiler only assumes is never reached. (a.c:1)"),
    ("br label %again ; again: ; br label %again", f"Component {NAME}: Nothing confirms that stop ends the program, as "
                                                   "external:stop says. It has a loop with no way out. (a.c:1)"),
    ("call void @abort() ; unreachable", ""),
], ids=["contradicted", "unconfirmed", "confirmed"])
def test_code_that_contradicts_the_contract_is_a_gap_of_its_own(bench: Bench, code: str, expected: str) -> None:
    files = {"a.c": f"never stop ir {code}\nnext ir %r = call i32 @stop(i32 %x) ; unreachable\n"}
    got = bench.run({NAME: fakes.describing(bench.contract(files, ("next",)), "stop")}, files)

    row, = got.component(NAME)["boundary_functions"]
    assert got.messages == expected and row["contradicted"] is expected.startswith(f"Component {NAME}: Contra")
    assert functions_of(got)["next"].modeled, "the manifest says what cannot be relied on"


@pytest.mark.parametrize("handles, says, expected", [
    (False, True, ""),
    (True, False, ""),
    (True, True,
     f"Component {NAME}: external:low leaves out exceptions because they end the program. In server one may not end it at "
     "once: main has a handler for exceptions from its call of next. (main.c:1)"),
], ids=["ends", "not-said", "caught"])
def test_an_exception_that_the_contract_says_ends_the_program_is_checked(
        bench: Bench, handles: bool, says: bool, expected: str) -> None:
    catches = ("%r = invoke i32 @next(i32 %x) to label %on unwind label %bad ; on: ; ret i32 %r ; "
               "bad: ; %p = landingpad { ptr, i32 } catch ptr null ; ret i32 1")
    files = {"a.c": "low and 1\nnext call low\n", "main.c": f"main ir {catches}\n" if handles else "main call next\n"}
    contract = fakes.describing(bench.contract(files, ("next",)), "low")
    contract["assumptions"][-1].update(lean_expr="returns or ends", ends_by_exception=says)
    contract["programs"] = [{"program_id": "server", "main_path": "main.c", "callers_checked": True, "function_ids": None}]
    got = bench.run({NAME: contract}, files)

    next_id, = (row.function_id for row in manifest_of(got).functions)
    assert got.messages == expected
    assert got.component(NAME)["exceptions_end_program"] == {"server": [] if handles else [next_id, "external:low"]}


def test_a_manifest_that_later_jobs_could_not_read_is_not_published(
        bench: Bench, monkeypatch: pytest.MonkeyPatch) -> None:
    files = {"a.c": "never stop ir unreachable\nnext call stop\n"}
    contract = fakes.describing(bench.contract(files, ("next",)), "stop")
    assert bench.run({NAME: contract}, files).component(NAME)["status"] == "generated"

    monkeypatch.setattr(returning, "place_of", lambda *_: ("lib/../lib.h", 1))
    got = bench.run({NAME: contract}, files)
    assert got.component(NAME)["status"] == "failed" and not got.has("lean_model_manifest")
    assert "must be a relative path inside the snapshot" in got.messages


def test_a_contract_that_describes_its_own_function_is_refused(bench: Bench) -> None:
    got = bench.run({NAME: fakes.describing(bench.contract(), "low")})
    assert got.component(NAME)["status"] == "failed" and not got.has("lean_model_manifest")
    assert "low:" in got.messages and "is a function of the contract" in got.messages


@pytest.mark.parametrize("before, after, expected", [
    ((), ("low",), {"low": "retired", "next": "regenerated", "last": "reused", "other": "reused"}),
    (("low",), (), {"low": "generated", "next": "regenerated", "last": "reused", "other": "reused"}),
], ids=["added", "removed"])
def test_an_assumption_that_comes_or_goes_replaces_the_models_it_affects(
        bench: Bench, before: tuple[str, ...], after: tuple[str, ...], expected: dict[str, str]) -> None:
    contract = bench.contract(CALLS, ("next", "last"))
    first = bench.run({NAME: fakes.describing(contract, *before)}, CALLS)
    got = bench.run({NAME: fakes.describing(contract, *after)}, CALLS, save_round(first, NAME, bench.folder))

    assert by_name(got.dispositions(NAME)) == expected


def test_a_run_keeps_the_job_only_while_the_contracts_are_the_same(bench: Bench) -> None:
    contract = bench.contract()
    got = bench.run({NAME: contract})

    assert bench.resumed(got).action == "REUSE"
    path = bench.folder / "data" / "lean" / "components" / f"{NAME}.json"
    path.write_text(json.dumps(fakes.describing(contract, "puts")), encoding="utf-8")
    assert bench.resumed(got).action == "RUN" and "input identity changed" in bench.resumed(got).reasons


@pytest.mark.parametrize("without_lean, files, generated, action", [
    (("packets", "second"), FILES, [], "RUN"),
    (("second",), FILES, ["packets"], "REUSE"),
    ((), {name: "error no such header" for name in FILES}, [], "REUSE"),
], ids=["no-image", "one-component", "nothing-compiles"])
def test_only_a_job_that_a_tool_kept_from_any_model_runs_again_on_a_resume(
        bench: Bench, without_lean: tuple[str, ...], files: dict[str, str], generated: list[str], action: str) -> None:
    contracts = {NAME: bench.contract(), "second": bench.contract(entries=("other",), name="second")}
    got = bench.run(contracts, files, lean=fakes.lean(fakes.FakeLean(without=without_lean)))

    assert [name for name in contracts if got.component(name)["status"] == "generated"] == generated
    assert len([gap for gap in got.result["gaps"] if gap["retryable"]]) == (action == "RUN")
    assert bench.resumed(got).action == action


def test_a_boundary_function_the_build_does_not_have_fails_the_component(bench: Bench) -> None:
    settings = f'boundary_functions = [{{ contract_id = "{NAME}", functions = ["lwo"] }}]'
    got = bench.run({NAME: bench.contract()}, settings=settings)
    assert got.component(NAME)["status"] == "failed" and "lwo" in got.messages


def test_a_unit_that_does_not_compile_is_named_and_the_others_are_still_modeled(bench: Bench) -> None:
    got = bench.run({NAME: bench.contract()}, {**FILES, "b.c": "error no such header"})

    assert "1 of 2 files did not compile" in got.messages and "b.c: error no such header" in got.messages
    assert got.component(NAME)["status"] == "generated"
    assert got.read("lean_source_regions", f"{fakes.PROFILE}/source-regions.json")["incomplete_units"] == ["b.c"]


def test_a_unit_whose_command_lost_an_option_is_named_and_the_others_are_still_modeled(bench: Bench) -> None:
    def scopes(run_root: Path) -> Any:
        store, [scope], unavailable = fakes.scopes(FILES)(run_root)
        a, b = scope.compile_commands
        return store, [replace(scope, compile_commands=(a, {**b, "dropped_options": ["@flags.rsp"]}))], unavailable

    got = bench.run({NAME: bench.contract()}, scopes=scopes)

    assert "1 of 2 files did not compile" in got.messages and "@flags.rsp" in got.messages
    assert got.result["terminal_status"] == "COMPLETED_WITH_GAPS"
    assert got.component(NAME)["status"] == "generated"
    assert got.read("lean_source_regions", f"{fakes.PROFILE}/source-regions.json")["incomplete_units"] == ["b.c"]


def test_a_build_without_any_compiled_unit_still_leaves_its_evidence(bench: Bench) -> None:
    got = bench.run({NAME: bench.contract()}, {name: "error no such header" for name in FILES})

    assert got.component(NAME)["status"] == "failed" and "no compile unit could be compiled" in got.messages
    [said] = [row["reason"] for row in got.result["gaps"] if "did not compile" in row["reason"]]
    assert said.startswith("2 of 2 files did not compile") and "a.c: error no such header" in said
    named = got.out / said.split("incomplete_units of ")[1]
    assert [row["path"] for row in json.loads(named.read_text())["incomplete_units"]] == ["a.c", "b.c"]
    assert got.has("lean_snapshot_inventory") and got.has("lean_source_regions")
    saved = load_capture(got.out / "lean_model_generation_tool_io" / fakes.PROFILE / "capture", got.out.parents[4])
    assert all(unit.error for unit in saved.capture.units.values())


COUNTS = {"a.c": "count top global i32 0\nset ir store i32 1, ptr @count ; ret i32 0\nbump ir store i32 9, ptr @count ; ret i32 0\n"
                 "main ir %a = call i32 @set(i32 %0) ; %b = call i32 @bump(i32 %a) ; ret i32 %b\n",
          "b.c": "other and 7\n"}


def keeping(contract: Mapping[str, Any], function: str) -> dict[str, Any]:
    """The contract with the fact that a variable stays small, which only this function has to keep."""
    kept_by = [row["function_id"] for row in contract["functions"] if row["function_id"].startswith(f"{function}:")]
    fact = {"assumption_id": "count-small", "kind": "data_invariant", "statement": "count is at most 4.",
            "guarantor": "component_owner", "guarantor_detail": "a.c", "formal_role": "hypothesis",
            "lean_expr": "u32(variable(count)) \u2264 4", "origin": "model", "source_refs": ["a.c: count"],
            "describes": [{"kind": "function_closure", "subject": function, "sha256": "0" * 64}],
            "keepers": {"classes": [], "established_by": [], "kept_by": kept_by, "ended_by": [], "wordings": []}}
    program = {"program_id": "a", "main_path": "a.c", "callers_checked": True, "function_ids": None}
    return {**contract, "assumptions": [*contract["assumptions"], fact], "programs": [program]}


def test_who_can_change_what_a_fact_speaks_of_is_worked_out_once_for_all_contracts(bench: Bench) -> None:
    contracts = {name: keeping(bench.contract(COUNTS, (name,), name), name) for name in ("set", "bump")}
    got = bench.run({**contracts, "plain": bench.contract(COUNTS, ("other",), "plain")}, COUNTS)

    found = examples.closed(ObjectAccess.from_mapping(got.read("lean_object_access", f"{fakes.PROFILE}/object-access.json")))
    assert found.inventory == manifest_of(got, "set").inventory
    assert sorted(row.contract_id for row in found.facts) == ["bump", "set"]
    for row in found.facts:
        published = ComponentContract.from_mapping(
            got.read("lean_component_contract", f"{row.contract_id}/component-contract.json"))
        fact = next(item for item in published.assumptions if item.assumption_id == row.assumption_id)
        assert row.answers(fact.content_sha256, row.listed) and row.listed == (row.contract_id,), "it is about the fact as the later jobs read it"
        assert {item.key: item.ways for item in row.functions} == {"set": (AccessWay.WRITE,), "bump": (AccessWay.WRITE,)}
        assert manifest_of(got, row.contract_id).fact_access == (row,)
    assert manifest_of(got, "plain").fact_access == (), "somebody looked, and this contract has no such fact"
    assert got.result["object_facts"] == {fakes.PROFILE: {"facts": 2, "answered": 2, "obstacles": {}}}


def test_what_other_threads_can_write_is_published_for_every_named_program(bench: Bench) -> None:
    files = {"a.c": "count top global i32 0\nlook ir %1 = load i32, ptr @count ; ret i32 %1\n"
                    "work ir store i32 %x, ptr @count ; ret i32 0\n"
                    "main ir %1 = call i32 @pthread_create(ptr null, ptr null, ptr @work, ptr null) ; "
                    "%r = call i32 @look(i32 %x) ; ret i32 %r\n", "b.c": "other and 7\n"}
    programs = [{"program_id": path, "main_path": path, "callers_checked": True, "function_ids": None}
                for path in ("a.c", "gone.c")]
    got = bench.run({"look": {**bench.contract(files, ("look",), "look"), "programs": programs}}, files)

    found = examples.closed(ThreadAccess.from_mapping(got.read("lean_thread_access", f"{fakes.PROFILE}/thread-access.json")))
    assert found.inventory == manifest_of(got, "look").inventory and not got.has("lean_object_access")
    program = found.program("a.c")
    assert program is not None and (row := program.function("look")) is not None
    assert [[line.key for line in item.written_in] for item in row.contested] == [["work"]]
    counts = got.result["thread_facts"][fakes.PROFILE]
    assert {name: value for name, value in counts.items() if name != "obstacles"} == {
        "programs": 2, "followed": 1, "functions": 1, "without_writes_by_others": 0}
    assert sum(counts["obstacles"].values()) == 1


@needs_fork
def test_a_program_over_its_limit_is_a_gap_and_the_others_keep_their_answers(bench: Bench) -> None:
    files = {"a.c": COUNTS["a.c"], "b.c": "main ir %1 = call i32 @set(i32 1) ; ret i32 %1\n"}
    contract = keeping(bench.contract(files, ("set",), "set"), "set")
    contract["programs"] = [{"program_id": path, "main_path": path, "callers_checked": True, "function_ids": None}
                            for path in ("a.c", "b.c")]
    follow = object_access.follow

    def endless(program: Any, main_path: str | None, *rest: Any, **more: Any) -> Any:
        while main_path == "b.c":
            pass
        return follow(program, main_path, *rest, **more)

    bench.monkeypatch.setattr(object_access, "follow", endless)
    got = bench.run({"set": contract}, files, settings="program_seconds = 1")

    why = "the program of b.c: following every pointer in it was given up: reading stopped after 1 seconds of processor time"
    assert [gap["reason"] for gap in got.result["gaps"]] == [
        f"for build profile {fakes.PROFILE}, nothing is known about who changes an object or which thread writes what in "
        f"one of the programs: {why}"]
    fact, = examples.closed(ObjectAccess.from_mapping(
        got.read("lean_object_access", f"{fakes.PROFILE}/object-access.json"))).facts
    assert fact.obstacles == (why,) and [row.key for row in fact.functions] == ["bump", "set"]
    threads = ThreadAccess.from_mapping(got.read("lean_thread_access", f"{fakes.PROFILE}/thread-access.json"))
    assert {row.main_path: bool(row.functions) for row in threads.programs} == {"a.c": True, "b.c": False}
    assert got.component("set")["status"] == "generated"


@needs_fork
def test_a_program_that_needs_too_much_memory_ends_alone() -> None:
    def grows() -> int:
        return len([bytearray(2**24) for _ in range(64)])  # Ends by itself, so a missing limit cannot use up the host.

    with pytest.raises(Unfollowed, match="more than 200 MB of memory"):
        alone(grows, 20, 200)
    assert alone(lambda: len(bytearray(2**26)), 20, 200) == 2**26
    with pytest.raises(KeyError, match="a mistake"):
        alone(lambda: {}["a mistake"], 20, 200)


def test_a_host_that_cannot_limit_a_program_does_not_start_it(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(multiprocessing, "get_all_start_methods", lambda: ["spawn"])
    started: list[int] = []
    with pytest.raises(Unfollowed, match="cannot limit the time and memory"):
        alone(lambda: started.append(1), 20, 200)
    assert not started


def test_objects_that_cannot_be_followed_cost_no_component_its_models(bench: Bench) -> None:
    def broken(*_: Any, **__: Any) -> Any:
        raise MemoryError("too many objects")

    bench.monkeypatch.setattr(job_module, "program_access", broken)
    got = bench.run({"set": keeping(bench.contract(COUNTS, ("set",), "set"), "set")}, COUNTS)

    assert got.component("set")["status"] == "generated"
    assert not got.has("lean_object_access") and not got.has("lean_thread_access")
    assert [gap["reason"] for gap in got.result["gaps"]] == [
        f"following the objects of build profile {fakes.PROFILE} failed: MemoryError: too many objects"]


@pytest.mark.parametrize("contracts, status, message", [
    ({}, "NOT_APPLICABLE", ""),
    ({"broken": "{"}, "COMPLETED_WITH_GAPS", "broken.json cannot be used"),
], ids=["none", "unreadable"])
def test_a_target_without_a_usable_contract_starts_no_tool(
        bench: Bench, contracts: dict[str, Any], status: str, message: str) -> None:
    def unused(_run_root: Path) -> Any:
        raise AssertionError("the C++ build was opened")

    got = bench.run(contracts, scopes=unused)
    assert got.result["terminal_status"] == status and message in got.messages


def test_a_contract_for_another_target_is_reported_but_is_no_gap(bench: Bench) -> None:
    contract = bench.contract()
    contract["snapshot"]["target"] = "example/other"
    got = bench.run({NAME: contract})
    assert got.result["terminal_status"] == "NOT_APPLICABLE"
    assert got.result["contracts_for_other_targets"] == [{"contract_id": NAME, "target": "example/other"}]
    assert got.result["gaps"] == [] and got.result["no_contract"] == (
        "no usable contract is for target example/packets or packets. The contracts in data/lean/components are for "
        "example/other. If one of these is the same target, set `target` to it")


def test_a_contract_about_files_that_the_source_does_not_have_is_listed_and_is_no_gap(bench: Bench) -> None:
    gone = bench.contract({"gone.c": "old and 1\n"}, ("old",), "gone")
    earlier = f'previous_rounds = [{{ contract_id = "gone", path = "saved", sha256 = "{"0" * 64}" }}]'
    listed = [{"contract_id": "gone", "configured_contract": plain(ComponentContract.from_mapping(gone).ref),
               "reason": "the source of this run has none of its files: gone.c"}]

    got = bench.run({NAME: bench.contract(), "gone": gone}, settings=earlier)
    assert got.result["terminal_status"] == "COMPLETED" and got.result["gaps"] == []
    assert [row["contract_id"] for row in got.result["components"]] == [NAME]
    assert got.result["not_applicable"] == listed and got.result["unused_previous_rounds"] == ["gone"]
    assert [row["contract_id"] for row in got.result["contract_choice"]["contracts"]] == ["gone", NAME]

    alone = bench.run({"gone": gone})
    assert alone.result["terminal_status"] == "NOT_APPLICABLE" and alone.result["not_applicable"] == listed
    assert alone.result["components"] == alone.result["gaps"] == [] and not alone.has("lean_model_manifest")


def test_a_contract_that_no_project_can_speak_for_is_a_gap(bench: Bench) -> None:
    outside = bench.contract({"app/a.c": "old and 1\n"}, ("old",), "outside")
    got = bench.run({"outside": outside}, scopes=lambda run_root: (
        None, [scope_of(run_root / "data" / "case", [], "lib")], {"app": "configure failed"}))

    assert got.component("outside")["status"] == "failed" and got.result["not_applicable"] == []
    assert [gap["retryable"] for gap in got.result["gaps"]] == [False, False]
    assert "no accepted C++ project has a source file of component outside" in got.messages


def test_a_target_named_like_that_of_a_contract_needs_the_setting_and_gets_no_models_without_it(bench: Bench) -> None:
    contract = bench.contract()
    contract["snapshot"]["target"] = "ddnet"

    def run(target: str, settings: str = "") -> Outcome:
        return run_job(bench.folder, bench.monkeypatch, identity_of(target, fakes.COMMIT, None), {NAME: contract},
                       fakes.scopes(FILES), lambda *_: FakeNative(), fakes.lean(), settings)

    got = run("ddnet-20.2.1")
    [gap] = got.result["gaps"]
    assert got.result["terminal_status"] == "COMPLETED_WITH_GAPS" and gap["retryable"] is False
    assert gap["reason"] == ("no usable contract is for target ddnet-20.2.1, but there are contracts for ddnet. If this is "
                             'the same target, set `target = "ddnet"` for this job')
    assert got.result["run_target_names"] == ["ddnet-20.2.1"] and got.result["contract_target_names"] == ["ddnet"]
    assert got.result["components"] == [] and not got.has("lean_model_manifest")

    assert run("other-ddnet").result["terminal_status"] == "NOT_APPLICABLE"
    corrected = run("ddnet-20.2.1", 'target = "ddnet"')
    assert corrected.result["terminal_status"] == "COMPLETED" and corrected.component(NAME)["status"] == "generated"
    assert corrected.result["no_contract"] is None


def test_a_previous_round_with_the_wrong_digest_is_refused_and_no_comparison_is_claimed(bench: Bench) -> None:
    contract = bench.contract()
    first = bench.run({NAME: contract})
    setting = save_round(first, NAME, bench.folder)
    got = bench.run({NAME: contract}, settings=setting[:setting.index('sha256 = "')] + f'sha256 = "{"0" * 64}" }}]')

    assert "previous round of component packets cannot be used" in got.messages
    assert got.has("lean_model_manifest") and not got.has("lean_model_round_items")


def test_a_failing_component_leaves_the_others(bench: Bench) -> None:
    files = {**FILES, "b.c": "other and 7\nlast call other\n"}
    contracts = {NAME: bench.contract(files), "second": bench.contract(files, ("other", "last"), "second")}
    settings = f'boundary_functions = [{{ contract_id = "{NAME}", functions = ["lwo"] }}]'
    got = bench.run(contracts, files, settings)

    assert got.component(NAME)["status"] == "failed" and got.component("second")["status"] == "generated"
    assert {name: got.component(name)["configured_contract"] for name in contracts} == {
        name: plain(ComponentContract.from_mapping(row).ref) for name, row in contracts.items()}
    assert set(functions_of(got, "second")) == {"other", "last"}


OLD, NEW = "1" * 40, "2" * 40


def for_commit(contract: Mapping[str, Any], commit: str | None) -> dict[str, Any]:
    """The contract as if it was written for ``commit``. Without one, it still has a digest of its source."""
    return {**contract, "snapshot": {**contract["snapshot"], "git_sha": commit, "content_algorithm": "tree",
                                     "content_sha256": "0" * 64}}


def test_the_job_finds_the_commit_and_the_target_in_the_source_history_of_the_run(bench: Bench) -> None:
    files = {"a.c": "shared and 3\n"}
    contracts = {name: for_commit(bench.contract(files, ("shared",), name), commit)
                 for name, commit in ((NAME, OLD), ("second", NEW))}
    for contract in contracts.values():
        contract["snapshot"]["target"] = "packets"
    got = run_job(bench.folder, bench.monkeypatch, (NEW, fakes.TARGET), contracts, fakes.scopes(files),
                  lambda *_: FakeNative(), fakes.lean())

    assert got.result["terminal_status"] == "COMPLETED" and got.result["run_target_names"] == ["packets"]
    [shared] = got.result["contract_choice"]["shared_functions"]
    assert shared["answered_by"] == "second" and got.result["contract_choice"]["commit"] == NEW
    assert got.component(NAME)["status"] == got.component("second")["status"] == "generated"
    assert manifest_of(got).snapshot.git_sha == NEW


@pytest.mark.parametrize("first, second, run, used, said", [
    (OLD, NEW, OLD, NAME, None),
    (OLD, NEW, NEW, "second", None),
    (NEW, NEW, NEW, None, "more than one of them is for the commit of this run, 222222222222. "
                          "Contracts: packets (222222222222), second (222222222222)"),
    (OLD, None, NEW, None, "none of them is for the commit of this run, 222222222222. "
                           "Contracts: packets (111111111111), second (no commit)"),
    (OLD, NEW, None, None, "the commit of this run is unknown. "
                               "Contracts: packets (111111111111), second (222222222222)"),
], ids=["first", "second", "both", "neither", "unknown"])
def test_the_contract_for_the_commit_of_the_run_answers_for_a_shared_function(
        bench: Bench, first: str, second: str | None, run: str | None, used: str | None, said: str | None) -> None:
    got = bench.run({NAME: for_commit(bench.contract(CALLS, ("low", "next")), first),
                     "second": for_commit(bench.contract(CALLS, ("low", "other"), "second"), second)}, CALLS, commit=run)

    choice = ContractChoice.from_mapping(got.read("lean_contract_choice", "contract-choice.json"))
    assert choice.to_dict() == got.result["contract_choice"]
    assert {row.contract_id: row.git_sha for row in choice.contracts} == {NAME: first, "second": second}
    [shared] = choice.shared_functions
    assert (shared.linkage_name, shared.answered_by) == ("low", used)
    assert [(gap["retryable"], gap["reason"]) for gap in got.result["gaps"]] == ([] if said is None else [
        (False, f"no contract answers for 1 function that several contracts list, because {said}. Functions: low")])
    for name in (NAME, "second"):
        published = got.read("lean_component_contract", f"{name}/component-contract.json")
        assert "low" in [row["linkage_name"] for row in published["functions"]], "facts still name it"
        low = functions_of(got, name)["low"]
        assert low.modeled and choice.answers(name, low.function_id) == (name == used)
        assert choice.answers(name, functions_of(got, name)["next" if name == NAME else "other"].function_id)


def test_functions_of_two_files_with_the_same_name_are_not_shared(bench: Bench) -> None:
    files = {"a.c": "local low and 1\nnext call low\n", "b.c": "\nlocal low and 2\nlast call low\n"}
    contracts = {name: bench.contract({path: files[path]}, ("low", caller), name)
                 for name, path, caller in ((NAME, "a.c", "next"), ("second", "b.c", "last"))}
    got = bench.run(contracts, files)

    assert [row["linkage_name"] for contract in contracts.values() for row in contract["functions"]].count("low") == 2
    assert all(functions_of(got, name)["low"].modeled for name in contracts)
    assert got.result["gaps"] == [] and got.result["contract_choice"]["shared_functions"] == []


def test_functions_that_are_gone_do_not_cost_the_contract_its_other_models(bench: Bench) -> None:
    first = {"a.c": "local low and 1\nlocal high and 3\nnext call low\n",
             "b.c": "local low and 2\nlocal high and 4\nlast call high\n"}
    # One file lost its "low", and its "high" has another name now.
    now = {**first, "b.c": "\nlocal top and 4\nlast call top\n"}
    contract = bench.contract(first, ("low", "high", "next", "last"))

    got = bench.run({NAME: contract}, now, commit="b" * 40)

    rows = {row.key: row for row in manifest_of(got).functions}
    assert {key for key, row in rows.items() if row.modeled} == {"low@a.c", "high@a.c", "next", "last", "top@b.c"}
    for key in ("low@b.c", "high@b.c"):
        assert rows[key].not_modeled_reason is NotModeledReason.SOURCE_UNAVAILABLE
        assert "no compiled definition" in str(rows[key].not_modeled_detail)
        assert rows[key].function_id in got.messages


def test_a_contract_that_cannot_be_used_still_answers_instead_of_one_for_another_commit(bench: Bench) -> None:
    broken = for_commit(bench.contract(CALLS, ("low", "other"), "second"), NEW)
    broken["libraries"] = [{"library_id": "gone-1", "sha256": "0" * 64, "sizes": []}]
    got = bench.run({NAME: for_commit(bench.contract(CALLS, ("low", "next")), OLD), "second": broken}, CALLS, commit=NEW)

    assert "second.json cannot be used" in got.messages and "no contract answers" not in got.messages
    assert [row["contract_id"] for row in got.result["components"]] == [NAME]
    assert [row["answered_by"] for row in got.result["contract_choice"]["shared_functions"]] == ["second"]


@pytest.mark.parametrize("commits, used", [((OLD, NEW), "only b.json is used, which is for the commit of this run"),
                                           ((OLD, OLD), "none is used"), ((NEW, NEW), "none is used")],
                         ids=["one", "neither", "both"])
def test_of_two_contracts_with_one_id_only_that_for_the_commit_of_the_run_is_used(
        bench: Bench, commits: tuple[str, str], used: str) -> None:
    written = {name: {**for_commit(bench.contract(entries=(entry,), name=name), commit), "contract_id": NAME}
               for name, entry, commit in zip("ab", ("low", "other"), commits, strict=True)}
    got = bench.run(written, commit=NEW)

    [gap] = got.result["gaps"]
    assert gap["reason"] == f"component contracts a.json, b.json have the same ID {NAME}, so {used}"
    assert len(got.result["components"]) == ("only" in used) == got.has("lean_contract_choice")
    if "only" in used:
        assert set(functions_of(got)) == {"other"}


def test_missing_cpp_output_is_a_gap_and_not_an_empty_result(bench: Bench) -> None:
    def gone(_run_root: Path) -> Any:
        raise ValueError("no accepted C++ build")

    got = bench.run({NAME: bench.contract()}, scopes=gone)
    assert got.result["terminal_status"] == "COMPLETED_WITH_GAPS"
    assert got.component(NAME)["status"] == "failed" and "no accepted C++ build" in got.messages


def test_unexpected_failure_keeps_its_traceback(bench: Bench) -> None:
    bench.monkeypatch.setattr(job_module, "check_manifest", lambda *_: ["the manifest leaves out low"])
    got = bench.run({NAME: bench.contract()})
    [trace] = (got.out / "lean_model_generation_tool_io" / "failures").iterdir()
    assert "the manifest leaves out low" in got.messages and "Traceback" in trace.read_text()
    assert json.dumps(got.component(NAME)).count("the manifest leaves out low") == 1
