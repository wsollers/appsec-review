"""Which compiled functions a contract leaves to an assumption, and which ones stop its functions."""
from __future__ import annotations

from collections.abc import Collection, Mapping
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from appsec_review.jobs.job_lean_model_generation.rounds import measured_digests
from appsec_review.lean.determination._fields import LIST_LIMIT, plain
from appsec_review.lean.determination.changes import rebind_contract
from appsec_review.lean.determination.component import ComponentContract
from appsec_review.lean.determination.description_tests import description_sha256
from appsec_review.lean.determination.inventory import CallGraph
from appsec_review.lean.determination.model import (
    BoundaryBody, BoundaryFunction, ModelManifest, ReturnReason, check_manifest,
)
from appsec_review.lean.determination.outside import Signature
from appsec_review.lean.determination.vocabulary import BoundarySource, FormalRole, ReturnKind
from appsec_review.lean.extract.boundary import blocking_functions, bounded_program, with_boundary
from appsec_review.lean.extract.installed import Installed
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
        return self.built(contract, program, blocking_functions(contract, program, self.graph) if advice else {})

    def built(self, contract: ComponentContract, program: Program, blocking: Any = None) -> ModelManifest:
        chain = Toolchain(fakes.LEAN, fakes.LEAN, fakes.IMAGE)
        origins = Origins(program.capture.source_root, {"/": fakes.IMAGE})
        self.package = build_manifest(program, self.graph, contract, chain, origins, "manifest:packets",
                                      blocking=blocking)
        return self.package.manifest

    def blocked(self, *described: str) -> dict[str, list[str]]:
        contract = self.contract(*described)
        found = blocking_functions(contract, bounded_program(contract, self.program), self.graph)
        return {name.split(":")[0]: [row.symbol for row in rows] for name, rows in found.items()}

    def reason(self, name: str) -> str:
        row, = (row for row in self.manifest(self.contract()).functions if row.linkage_name == name)
        assert not row.modeled
        return str(row.not_modeled_detail)


def body(key: str, path: str, line: int, outside: Any = None) -> BoundaryBody:
    return BoundaryBody(key, path, outside, False,
                        (ReturnReason(ReturnKind.RETURNS, "It returns to its caller.", path, line),), ())


def modeled(manifest: ModelManifest) -> dict[str, bool]:
    return {str(row.linkage_name): row.modeled for row in manifest.functions}


def test_the_contract_decides_and_the_setting_only_adds(tmp_path: Path) -> None:
    code = Code(tmp_path, {"a.c": "low and 1\nhigh and 2\nnext call low high puts\n"}, ("next",))

    assert modeled(code.manifest(code.contract())) == {"next": True, "low": True, "high": True}
    manifest = code.manifest(code.contract("low", "puts"), extra=("low", "high"))

    assert modeled(manifest) == {"next": True}
    assert manifest.boundary_functions == (
        BoundaryFunction.of("high", BoundarySource.SETTING, ("external:high",), (body("high", "a.c", 2),),
                            changed=()),
        BoundaryFunction.of("low", BoundarySource.CONTRACT, ("external:low",), (body("low", "a.c", 1),), changed=()),
    ), "the build lacks puts"
    assert check_manifest(manifest, code.contract("low", "puts")) == ()
    unknown = replace(manifest, boundary_functions=(replace(manifest.boundary_functions[1], assumption_ids=("external:lwo",)),))
    assert check_manifest(unknown, code.contract("low", "puts")) == (
        "boundary function low names unknown assumption external:lwo",)
    assert closed(manifest) == manifest, "read back through the published schema"


def test_each_compiled_body_behind_an_assumption_is_listed_with_its_file(tmp_path: Path) -> None:
    files = {"a.c": "low and 1\nzip and 1\n", "b.c": "low and 2\n", "c.c": "image head and 3\nnext call low head\n"}
    code = Code(tmp_path, files, ("next",))
    manifest = code.manifest(code.contract("low", "low/0123456789", "head"), extra=("zip",))
    head, low, unused = manifest.boundary_functions

    assert low.bodies == (body("low@a.c", "a.c", 1), body("low@b.c", "b.c", 1))
    assert low.assumption_ids == ("external:low", "external:low/0123456789") and low.in_target
    assert head.bodies == (body("head", "usr/include/lib.h", 1, fakes.IMAGE),) and not head.in_target
    assert unused.symbol == "zip" and unused.assumption_ids == (), "no model calls it"
    assert {body.key for row in manifest.boundary_functions for body in row.bodies} <= set(code.graph.rows)
    assert closed(manifest) == manifest


@pytest.mark.parametrize("code, contradicted", [("unreachable", True), ("call void @abort() ; unreachable", False)],
                         ids=["runs-off", "ends"])
def test_the_code_is_compared_with_an_assumption_that_a_function_never_returns(
        tmp_path: Path, code: str, contradicted: bool) -> None:
    code_ = Code(tmp_path, {"a.c": f"never stop ir {code}\nlow and 1\nnext ir %r = call i32 @stop(i32 %x) nounwind ; unreachable\n"
                                   "last call low\n"}, ("next", "last"))
    contract = code_.contract("stop", "low")
    manifest = code_.manifest(contract)
    low, stop = manifest.boundary_functions

    assert modeled(manifest) == {"next": True, "last": True} and check_manifest(manifest, contract) == ()
    assert (stop.said_to_end, stop.never_returns, stop.contradicted) == (("external:stop",), not contradicted, contradicted)
    assert (low.said_to_end, low.never_returns, low.contradicted) == ((), False, False), "nothing says that it ends"
    assert closed(manifest) == manifest
    silent = replace(manifest, boundary_functions=(
        low, BoundaryFunction.of(stop.symbol, stop.source, stop.assumption_ids, stop.bodies)))
    assert check_manifest(silent, contract) == (
        "boundary function stop does not list that external:stop says it ends the program",)
    with pytest.raises(ValueError, match="does not follow from the bodies"):
        BoundaryFunction.from_mapping({**manifest.to_dict()["boundary_functions"][1], "contradicted": not contradicted}, "row")


@pytest.mark.parametrize("code, lean_expr, listed", [
    ("call void @__cxa_throw(ptr null, ptr null, ptr null) ; unreachable", "throws; requires arg1 > 0", False),
    ("call void @__cxa_throw(ptr null, ptr null, ptr null) ; unreachable", "returns", True),
    ("unreachable", "throws", True),
    ("call void @abort() ; unreachable", "throws", True),
], ids=["throws", "said-to-return", "runs-off", "aborts"])
def test_a_function_that_is_described_as_throwing_does_not_have_to_end_the_program(
        tmp_path: Path, code: str, lean_expr: str, listed: bool) -> None:
    code_ = Code(tmp_path, {"a.c": f"never stop ir {code}\n"
                                   "next ir %r = call i32 @stop(i32 %x) ; unreachable\n"}, ("next",))
    contract = code_.contract("stop")
    contract = replace(contract, assumptions=tuple(
        replace(row, lean_expr=lean_expr, formal_role=FormalRole.HYPOTHESIS) if row.assumption_id == "external:stop" else row
        for row in contract.assumptions))
    stop, = code_.manifest(contract).boundary_functions
    assert stop.said_to_end == ("external:stop",) * listed


@pytest.mark.parametrize("code, listed", [
    ("callbr void asm \"\", \"\"() to label %d [label %d] ; d: ; ret i32 0", True),
    ("%r = call i32 @inner(i32 %x) ; ret i32 %r", True),
    ("call void asm \"ret\", \"\"() ; unreachable", True),
    ("call void @__cxa_throw(ptr null, ptr null, ptr null) ; unreachable", False),
], ids=["unread", "calls-unread", "assembly", "throws"])
@pytest.mark.parametrize("lean_expr", ["throws", "throws; requires arg1.toNat = 0"])
def test_code_after_a_call_that_may_come_back_is_not_ruled_out_by_a_body_nobody_can_read(
        tmp_path: Path, lean_expr: str, code: str, listed: bool) -> None:
    """The function isn't declared as one that never returns, so its callers have code after the call."""
    code_ = Code(tmp_path, {"a.c": "inner ir indirectbr ptr null, [label %a] ; a: ; ret i32 0\n"
                                   f"stop ir {code}\nnext ir %r = call i32 @stop(i32 %x) ; ret i32 %r\n"}, ("next",))
    contract = code_.contract("stop")
    contract = replace(contract, assumptions=tuple(
        replace(row, lean_expr=lean_expr, formal_role=FormalRole.HYPOTHESIS) if row.assumption_id == "external:stop" else row
        for row in contract.assumptions))
    stop, = code_.manifest(contract).boundary_functions
    assert stop.said_to_end == ("external:stop",) * listed


def test_throwing_through_a_helper_does_not_hide_what_else_the_helper_does(tmp_path: Path) -> None:
    throw = "call void @__cxa_throw(ptr null, ptr null, ptr null) ; unreachable"
    other = {"throw": throw, "exit": "call void @exit(i32 %x) ; unreachable", "loop": "br label %b",
             "ret": "ret i32 0", "off": "unreachable"}
    files = {"n.c": "".join(f"next_{name} ir %r = call i32 @stop_{name}(i32 %x) ; unreachable\n" for name in other)}
    for name, code in other.items():
        files[f"{name}.c"] = (f"never inner_{name} ir %c = icmp eq i32 %x, 0 ; br i1 %c, label %a, label %b ; a: ; {throw} ; b: ; {code}\n"
                              f"never stop_{name} ir %r = call i32 @inner_{name}(i32 %x) ; unreachable\n")
    code_ = Code(tmp_path, files, [f"next_{name}" for name in other])
    contract = code_.contract(*(f"stop_{name}" for name in other))
    contract = replace(contract, assumptions=tuple(
        replace(row, lean_expr="throws", formal_role=FormalRole.HYPOTHESIS) if row.assumption_id.startswith("external:") else row
        for row in contract.assumptions))
    assert {row.symbol: bool(row.said_to_end) for row in code_.manifest(contract).boundary_functions} == {
        f"stop_{name}": name != "throw" for name in other}


@pytest.mark.parametrize("missing", [False, True], ids=["library", "a-file-did-not-compile"])
def test_a_function_without_a_body_that_is_said_to_throw_needs_every_file_compiled(tmp_path: Path, missing: bool) -> None:
    files = {"a.c": "next ir %r = call i32 @stop(i32 %x) ; ret i32 %r\n", **({"b.c": "error: no such header\n"} if missing else {})}
    code_ = Code(tmp_path, files, ("next",))
    contract = code_.contract("stop")
    contract = replace(contract, assumptions=tuple(
        replace(row, lean_expr="throws", formal_role=FormalRole.HYPOTHESIS) if row.assumption_id == "external:stop" else row
        for row in contract.assumptions))
    manifest = code_.manifest(contract)
    assert manifest.boundary_functions == ()
    pins, = (row.describes for row in manifest.generated_assumptions if row.assumption_id == "external:stop")
    contract = replace(contract, assumptions=tuple(
        replace(row, describes=pins) if row.assumption_id == "external:stop" else row for row in contract.assumptions))
    measured = measured_digests(contract, manifest, code_.graph, Installed(fakes.IMAGE))
    assert [pin.sha256 is None for pin in pins] == [missing]
    assert rebind_contract(contract, code_.graph, measured).contract.assumption("external:stop").pinned != missing


def test_a_boundary_leaves_constants_readable(tmp_path: Path) -> None:
    code = Code(tmp_path, {"a.c": "low and 1\nlimit read table\nnext call limit low\n"}, ("next",))
    assert modeled(code.manifest(code.contract("low"))) == {"next": True, "limit": True}


def test_a_manifest_without_boundary_functions_does_not_mention_them(tmp_path: Path) -> None:
    code = Code(tmp_path, {"a.c": "print call puts\n"}, ("print",))
    assert "boundary_functions" not in code.manifest(code.contract("puts")).to_dict()


@pytest.mark.parametrize("described, start", [(LONG, ""), (f"{LONG}@a.c", "local "), ("low/0123456789", "")],
                         ids=["hashed", "hashed-local", "typed"])
def test_the_id_of_the_generated_assumption_is_the_one_that_counts(tmp_path: Path, described: str, start: str) -> None:
    symbol = described.split("/")[0]
    name = symbol.split("@")[0]
    code = Code(tmp_path, {"a.c": f"{start}{name} and 1\nnext call {name}\n"}, ("next",))
    generated = {row.assumption_id for row in code.manifest(code.contract(), extra=(symbol,)).generated_assumptions}
    own, = {row for row in generated if row.startswith("external:")}
    name = described.replace(symbol, own.removeprefix("external:"))

    assert modeled(code.manifest(code.contract(name))) == {"next": True}


@pytest.mark.parametrize("described, extra", [
    ("low", ()), ("near", ()), ("puts", ("low",)), ("puts", ("near",)), ("deep@a.c", ()), ("puts", ("deep@a.c",)),
], ids=["contract", "contract-alias", "setting", "setting-alias", "contract-local", "setting-local"])
def test_an_assumption_never_replaces_a_function_of_the_contract(
        tmp_path: Path, described: str, extra: tuple[str, ...]) -> None:
    code = Code(tmp_path, {"a.c": "low and 1\nnear alias low\nlocal deep and 1\nnext call near deep\n"},
                ("low", "deep", "next"))
    with pytest.raises(ManifestError, match=r"(low|deep):\S* is a function of the contract"):
        code.manifest(code.contract(described), extra)


def test_a_function_only_its_own_file_can_call_is_not_the_one_described(tmp_path: Path) -> None:
    code = Code(tmp_path, {"a.c": "local low and 1\nnext call low\n", "b.c": "low and 2\nfar call low\n"}, ("next", "far"))
    manifest = code.manifest(code.contract("low"))

    rows = {row.linkage_name: row for row in manifest.functions}
    assert set(rows) == {"next", "low", "far"} and rows["next"].callees == (rows["low"].function_id,)
    assert "external:low" in rows["far"].assumption_ids and "external:low" not in rows["next"].assumption_ids


def test_functions_of_one_name_that_only_their_own_files_can_call_stay_apart(tmp_path: Path) -> None:
    code = Code(tmp_path, {"a.c": "local low asm\nnext call low\n", "b.c": "local low and 2\nfar call low\n"},
                ("next", "far"))
    contract = code.contract("low@a.c")
    manifest = code.manifest(contract)
    rows, (row,) = {item.linkage_name: item for item in manifest.functions}, manifest.boundary_functions

    assert modeled(manifest) == {"next": True, "far": True, "low": True} and rows["low"].unit == "b.c"
    assert "external:low@a.c" in rows["next"].assumption_ids and rows["far"].callees == (rows["low"].function_id,)
    assert row == BoundaryFunction.of("low", BoundarySource.CONTRACT, ("external:low@a.c",),
                                      (body("low@a.c", "a.c", 1),), (), "a.c", ())
    assert row.key == "low@a.c" and check_manifest(manifest, contract) == () and closed(manifest) == manifest
    texts = code.package.modules
    assert '"low@a.c"' in texts["Model.a_c.next"] and '"low' not in texts["Model.b_c.far"]
    said, = (item.statement for item in manifest.generated_assumptions if item.assumption_id == "external:low@a.c")
    assert Signature.read(said).symbol == "low@a.c"


def test_copies_of_one_inline_function_are_left_out_together(tmp_path: Path) -> None:
    head = "local image head and 3\n"
    code = Code(tmp_path, {"a.c": f"{head}next call head\n", "b.c": f"{head}far call head\n"}, ("next", "far"))
    name = "head@usr/include/lib.h"
    manifest = code.manifest(code.contract(name))

    assert modeled(manifest) == {"next": True, "far": True}
    assert all(f"external:{name}" in row.assumption_ids for row in manifest.functions)
    assert manifest.boundary_functions[0].bodies == (body(name, "usr/include/lib.h", 1, fakes.IMAGE),)
    said, = (item.statement for item in manifest.generated_assumptions if item.assumption_id == f"external:{name}")
    assert Signature.read(said).symbol == name


def test_a_function_only_its_own_file_can_call_can_end_the_program(tmp_path: Path) -> None:
    code = Code(tmp_path, {"a.c": "local never stop ir call void @abort() ; unreachable\n"
                                  "next ir %r = call i32 @stop(i32 %x) noreturn ; unreachable\n"}, ("next",))
    contract = code.contract("stop@a.c")
    row, = code.manifest(contract).boundary_functions

    assert (row.said_to_end, row.never_returns, row.contradicted) == (("external:stop@a.c",), True, False)
    assert check_manifest(code.manifest(contract), contract) == ()


def test_reading_the_code_without_the_contracts_boundary_is_refused(tmp_path: Path) -> None:
    code = Code(tmp_path, {"a.c": "low and 1\nnext call low\n"}, ("next",))
    with pytest.raises(ManifestError, match="they are modeled: low"):
        code.built(code.contract("low"), code.program)


def test_an_unknown_boundary_function_is_refused(tmp_path: Path) -> None:
    code = Code(tmp_path, {"a.c": "low and 1\nlocal deep and 1\nnext call low deep\n"}, ("next",))
    with pytest.raises(ManifestError, match="no such functions: deep, lwo. .* ends with @ and the file it is in"):
        code.manifest(code.contract(), extra=("lwo", "deep"))


def test_the_program_with_a_boundary_leaves_the_first_one_as_it_was(tmp_path: Path) -> None:
    code = Code(tmp_path, {"a.c": "low and 1\nnext call low\n"}, ("next",))
    other = with_boundary(code.program, ("low",))

    assert other is not code.program and with_boundary(other, ("low",)) is other
    assert not code.program.project.boundary and other.project.boundary == {"low"}
    assert modeled(code.manifest(code.contract())) == {"next": True, "low": True}


@pytest.mark.parametrize("text, entries, expected", [
    ("unzip call inner\ninner asm\nnext call unzip\n", ("next",), {"next": ["unzip"]}),
    ("unzip asm\nlocal mine call unzip\nnext call mine\n", ("next",), {"next": ["unzip"]}),
    ("unzip asm\nmine call unzip\nnext call mine\n", ("next", "mine"),
     {"next": ["unzip"], "mine": ["unzip"]}),
    ("unzip asm\nhash asm\nnext call unzip hash\n", ("next",), {"next": ["hash", "unzip"]}),
    ("unzip asm\nmine asm\nnext call unzip mine\n", ("next", "mine"), {}),
    ("local unzip asm\nnext call unzip\n", ("next",), {"next": ["unzip@a.c"]}),
    ("local unzip asm\nnext call unzip\n", ("next", "unzip"), {}),
    ("low and 1\nnext call low\n", ("next",), {}),
], ids=["first-outside", "through-local", "through-contract", "two", "own-reason", "only-local", "own-local", "modeled"])
def test_the_first_function_outside_the_contract_is_named(
        tmp_path: Path, text: str, entries: tuple[str, ...], expected: dict[str, list[str]]) -> None:
    assert Code(tmp_path, {"a.c": text}, entries).blocked() == expected


@pytest.mark.parametrize("files, expected", [
    ({"net/serve.c": "serve asm\n", "main.c": "next call serve\n"},
     "serve (net/serve.c) is compiled from the target, so it belongs in this contract or in another one."),
    ({"b.c": "unzip asm\n", "a.c": "hash asm\nnext call unzip hash\n"},
     "hash (a.c) and unzip (b.c) are compiled from the target, so they belong in this contract or in others."),
    ({"a.c": "low asm\n", "b.c": "low and 2\n", "c.c": "next call low\n"},
     "low (a.c, b.c) is compiled from the target, so it belongs in this contract or in another one."),
    ({"a.c": "image head asm\nnext call head\n"},
     f"head (usr/include/lib.h in {fakes.IMAGE.name}) is not part of the target."),
    ({"a.c": "image head asm\nlow asm\nnext call head low\n"},
     "low (a.c) is compiled from the target, so it belongs in this contract or in another one. "
     f"head (usr/include/lib.h in {fakes.IMAGE.name}) is not part of the target."),
], ids=["one", "two", "several-bodies", "not-the-targets", "both"])
def test_the_reason_says_where_the_code_that_stops_a_function_belongs(
        tmp_path: Path, files: dict[str, str], expected: str) -> None:
    reason = Code(tmp_path, files, ("next",)).reason("next")
    assert reason.endswith(f"Only functions outside this contract stop it. {expected}") and "assumption" not in reason


def test_a_symbol_without_a_compiled_body_never_stops_a_function(tmp_path: Path) -> None:
    code = Code(tmp_path, {"a.c": "next call puts\n"}, ("next",))
    manifest = code.manifest(code.contract())

    assert code.blocked() == {} and modeled(manifest) == {"next": True} and manifest.boundary_functions == ()
    assert "external:puts" in {row.assumption_id for row in manifest.generated_assumptions}


@pytest.mark.parametrize("types, sentence", [
    ("i32", ""),
    ("i32 (i32, i32)", ""),
    ("i32 (...)", " It takes 0 fixed arguments and then a variable number of others."),
    ("i32 (i32, ...)", " It takes 1 fixed argument and then a variable number of others."),
    ("i32 (i32, i32, ...)", " It takes 2 fixed arguments and then a variable number of others."),
], ids=["plain", "typed", "none", "one", "two"])
def test_the_assumption_says_where_the_variable_arguments_start(tmp_path: Path, types: str, sentence: str) -> None:
    code = Code(tmp_path, {"a.c": f"next ir %r = call {types} @log(i32 %x, i32 7); ret i32 %r\n"}, ("next",))
    said, = (row.statement for row in code.manifest(code.contract()).generated_assumptions
             if row.assumption_id == "external:log")
    assert said.startswith("log, compiled as i32 (i32, i32), is not modeled. ")
    assert said.endswith(f" that the statement spells out.{sentence}")


def test_describing_every_function_that_stops_another_gives_it_a_model(tmp_path: Path) -> None:
    code = Code(tmp_path, {"a.c": "unzip asm\nhash asm\nnext call unzip hash\n"}, ("next",))
    assert code.blocked("unzip") == {"next": ["hash"]}
    assert modeled(code.manifest(code.contract("unzip", "hash"))) == {"next": True}


def test_several_different_definitions_of_one_name_can_be_described(tmp_path: Path) -> None:
    code = Code(tmp_path, {"a.c": "low and 1\n", "b.c": "low and 2\n", "c.c": "next call low\n"}, ("next",))

    assert code.blocked() == {"next": ["low"]}
    assert modeled(code.manifest(code.contract("low"))) == {"next": True}


def test_the_variables_that_a_described_function_can_write_are_listed(tmp_path: Path) -> None:
    code = Code(tmp_path, {"a.c": "\n".join((
        "count top internal global i32 0", "total top global i32 0", "unused top global i32 0",
        "note ir store i32 1, ptr @count ; store i32 1, ptr @unused ; ret i32 0",
        "ask ir %f = inttoptr i32 %x to ptr ; %r = call i32 %f(i32 1) ; ret i32 0", "high and 2",
        "next ir %a = load i32, ptr @count ; %b = load i32, ptr @total ; %c = call i32 @note(i32 %a) ; "
        "%d = call i32 @ask(i32 %b) ; %e = call i32 @high(i32 %x) ; ret i32 0", ""))}, ("next",))
    manifest = code.manifest(code.contract("note", "ask", "high"))
    ask, high, note = manifest.boundary_functions

    row, = (row for row in manifest.functions if row.linkage_name == "next")
    assert {item.name for item in row.variables} == {"count@a.c", "total"}
    assert note.changed_variables == ("count@a.c",), "no model has the variable unused"
    assert high.changed_variables == () and high.changed_reason is None
    assert ask.changed_variables is None and "ask" in str(ask.changed_reason) and "pointer" in str(ask.changed_reason)
    assert closed(manifest) == manifest


def test_a_row_says_which_variables_change_or_why_that_is_not_known() -> None:
    row = BoundaryFunction.of("low", BoundarySource.CONTRACT, (), (body("low", "a.c", 1),))
    mapping = plain(row)
    assert mapping["changed_variables"] is None and mapping["changed_reason"]
    for wrong in ({"changed_variables": []}, {"changed_reason": None}):
        with pytest.raises(ValueError, match="given exactly if"):
            BoundaryFunction.from_mapping({**mapping, **wrong}, "row")


def test_a_manifest_has_room_for_more_functions_than_an_ordinary_list(tmp_path: Path) -> None:
    names = [f"f{number}" for number in range(LIST_LIMIT + 1)]
    lines = "".join(f"{name} and {number}\n" for number, name in enumerate(names))
    code = Code(tmp_path, {"a.c": f"{lines}all call {' '.join(names)}\n"}, ("all",))
    contract = code.contract()

    manifest = closed(code.manifest(contract))
    everything, = (row for row in manifest.functions if row.linkage_name == "all")
    assert min(map(len, (manifest.modules, manifest.generated_assumptions, everything.callees))) > LIST_LIMIT
    assert check_manifest(manifest, contract) == ()


def test_a_description_is_recognized_whichever_type_of_the_function_comes_first(tmp_path: Path) -> None:
    call = "ir %r = call i32 (i32, ...) @log(i32 %x, {} 7); ret i32 %r"
    files = {"a.c": f"above {call.format('i32')}\nbelow {call.format('i64')}\n"}

    def seen(name: str, *entries: str) -> dict[str, str]:
        code = Code(tmp_path / name, files, entries)
        contract = code.contract()
        return {row.statement: description_sha256(row, contract) for row in code.manifest(contract).generated_assumptions
                if row.assumption_id.startswith("external:log")}

    both, alone = seen("both", "above", "below"), seen("alone", "below")
    assert len(both) == 2 and alone.items() <= both.items()
