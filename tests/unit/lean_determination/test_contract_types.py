"""What a component contract and its model must say about each other."""
from __future__ import annotations

from dataclasses import replace
from typing import Any

import pytest

from appsec_review.lean.determination import vocabulary as V
from appsec_review.lean.determination.component import (
    BuildDifference,
    ComponentContract,
    ExternalAssumption,
    FactWording,
    Precondition,
    Program,
    constructed_class,
    split_name,
)
from appsec_review.lean.determination.identity import Dependency
from appsec_review.lean.determination.model import (
    CallPlace,
    FunctionCorrespondence,
    ModelManifest,
    OwnObject,
    RegisterLayout,
    RegisterMember,
    UncheckedLimit,
    check_manifest,
)
from appsec_review.lean.determination.proposition import used_assumptions
from appsec_review.lean.determination.vocabulary import DependencyKind as K
from tests.unit.lean_determination.examples import FACT, HOLDS, PATH, Target, buffered, closed, sha


def generated(name: str, kind: V.AssumptionKind = V.AssumptionKind.LIBRARY_BEHAVIOR) -> ExternalAssumption:
    pin = Dependency(K.PROGRAM if kind is V.AssumptionKind.CONCURRENCY else K.LIBRARY, name, sha(name))
    return ExternalAssumption(name, kind, f"Said by {name}.", V.Guarantor.LIBRARY, "outside", V.FormalRole.AMBIENT,
                              None, V.AuthorKind.DETERMINISTIC, (), (pin,))


def test_a_statement_relies_only_on_what_its_function_can_run() -> None:
    threads = V.AssumptionKind.CONCURRENCY
    target = Target(scope=("parse", "read_u16", "serve"), generated=(
        ("serve", generated("library:unused")), ("read_u16", generated("library:called")),
        *((name, replace(generated(f"thread:{name}", threads), guarantor=V.Guarantor.CALLER))
          for name in ("parse", "read_u16"))))
    everywhere = replace(generated("settings"), kind=V.AssumptionKind.ENVIRONMENT,
                         describes=(Dependency(K.ENVIRONMENT, "settings", sha("settings")),))
    contract = replace(target.contract, assumptions=(target.assumption, everywhere))
    assert used_assumptions("parse", contract, target.manifest) == (
        "caller-length", "library:called", "settings", "thread:parse")
    assert used_assumptions("read_u16", contract, target.manifest) == (
        "library:called", "settings", "thread:read_u16")


def test_a_compiled_version_the_contract_does_not_tell_apart_is_refused() -> None:
    target = Target()
    contract = target.contract
    first = contract.functions[0]
    other = replace(contract, functions=(replace(first, unit="src/other.cpp"), *contract.functions[1:]))
    assert check_manifest(target.manifest, contract) == ()
    assert any("parse" in item for item in check_manifest(replace(target.manifest, contract=other.ref), other))
    with pytest.raises(ValueError, match="linkage_name"):
        ComponentContract.from_mapping(replace(contract, functions=(
            replace(first, unit="src/packet.cpp", linkage_name=None), *contract.functions[1:])).to_dict())


def test_an_interface_calls_only_functions_the_contract_lists() -> None:
    contract = Target().contract
    network = contract.interfaces[0]
    for wrong in (replace(network, calls=("serve",)), replace(network, interface_id="parse")):
        with pytest.raises(ValueError):
            ComponentContract.from_mapping(replace(contract, interfaces=(wrong,)).to_dict())


def test_an_ordinary_condition_is_part_of_the_statement_and_one_for_confirmations_is_not() -> None:
    order = ExternalAssumption("call-order", V.AssumptionKind.CALLER_OBLIGATION, "serve makes a buffer first.",
                               V.Guarantor.CALLER, "serve", V.FormalRole.HYPOTHESIS, "ptr(p) ≠ null",
                               V.AuthorKind.HUMAN, (), ())
    only = Precondition("ready", "The buffer was made before.", "ptr(p) ≠ null", ("call-order",), True)
    target = Target(facts=(order,), on_entry=(only,))
    parse = target.contract.function("parse")
    assert parse is not None
    assert [row.precondition_id for row in parse.required] == ["length"]
    assert parse.limits == (only,)
    assert used_assumptions("parse", target.contract, target.manifest) == ("caller-length",)


OTHER = replace(FACT, assumption_id="buffer-size", lean_expr="u32(p) ≤ 9")
FREED = replace(HOLDS, precondition_id="freed", lean_expr="u32(p) ≤ 4")


def fact(**changes: Any) -> dict[str, Any]:
    return {"facts": (replace(FACT, **changes),)}


def keepers(**changes: Any) -> dict[str, Any]:
    assert FACT.keepers is not None
    return fact(keepers=replace(FACT.keepers, **changes))


@pytest.mark.parametrize("change, message", [
    (fact(guarantor=V.Guarantor.CALLER), "is a data_invariant, which caller cannot guarantee"),
    (fact(kind=V.AssumptionKind.CALLER_OBLIGATION), "is a caller_obligation, which component_owner cannot guarantee"),
    (fact(keepers=None), "requires keepers exactly when it is a data_invariant"),
    (fact(kind=V.AssumptionKind.CALLER_OBLIGATION, guarantor=V.Guarantor.CALLER),
     "requires keepers exactly when it is a data_invariant"),
    (fact(formal_role=V.FormalRole.AMBIENT, lean_expr=None), "so it needs a formal expression"),
    (keepers(kept_by=("buffer_add", "session_touch", "parse")),
     "session_touch.*When another contract has them, state the fact there as well"),
    (keepers(contracts=("packet",)), "names its own contract in keepers.contracts"),
    (keepers(starts_by="buffer-count"), "buffer-count.*must each be a caller_obligation of this contract"),
    (keepers(wordings=(FactWording("buffer_add", "u32(object) ≤ 4", "object", "caller-length"),)),
     "caller-length says that buffer-count's object is left alone.*no precondition can name it"),
    (keepers(classes=("net::Other",)), "must list class net::Buffer, because buffer_new is its member"),
    (keepers(ended_by=("buffer_free", "buffer_add")), "lists a function twice"),
    (keepers(wordings=(FactWording("read_u16", "u32(p) ≤ 4"),)), "words the fact for .*read_u16.*does not list"),
    (keepers(kept_by=("buffer_add",)), "needs buffer-count, so its keepers must list parse"),
    ({"on_entry": (replace(HOLDS, lean_expr="u32(p) ≤ 5"),)}, "must have exactly the expression of the one"),
    ({"on_entry": (replace(HOLDS, assumption_ids=("buffer-count", "caller-length")),)},
     "must have exactly the expression of the one"),
    ({"on_entry": (replace(HOLDS, confirms_only=True),)}, "so only the caller can be accountable for it"),
    ({"on_entry": (HOLDS, Precondition("short", "n is small.", "n.toNat ≤ 9", ("caller-length",), True))},
     "caller-length.*used by a confirms_only precondition and by another"),
    ({"differences": (BuildDifference("threads", "One.", "Two.", ("no-such-assumption",), ()),)},
     "difference threads names unknown assumptions .*no-such-assumption"),
    ({"programs": (Program("client", PATH, True, ("parse", "render")),)},
     "program client contains unknown functions .*render"),
], ids=["wrong-guarantor", "wrong-kind", "no-keepers", "keepers-on-a-duty", "no-expression", "other-contract",
        "own-contract", "start-not-a-duty", "apart-is-a-condition",
        "class-missing", "listed-twice", "wording-not-listed", "user-not-listed", "other-expression", "two-reasons",
        "limit-on-a-fact", "limit-and-condition", "difference", "program-function"])
def test_a_contract_that_contradicts_itself_is_refused(change: dict[str, Any], message: str) -> None:
    made: dict[str, Any] = {"facts": (FACT,), "on_entry": (HOLDS,), **change}
    target = replace(buffered(), **made)
    with pytest.raises(ValueError, match=message):
        target.contract


def test_facts_must_not_need_each_other_to_be_established() -> None:
    contract = replace(buffered(), facts=(FACT, OTHER)).contract
    needy = {"buffer_new": replace(HOLDS, lean_expr="u32(p) ≤ 9", assumption_ids=("buffer-size",)),
             "buffer_add": HOLDS}
    circle = tuple(replace(row, keepers=replace(row.keepers, established_by=(first,), kept_by=(second, "parse")))
                   if row.keepers else row for row, first, second in (
                       (contract.assumptions[0], "", ""), (contract.assumptions[1], "buffer_new", "buffer_add"),
                       (contract.assumptions[2], "buffer_add", "buffer_new")))
    wrong = replace(contract, assumptions=circle, functions=tuple(
        replace(row, preconditions=(needy[row.function_id],)) if row.function_id in needy else row
        for row in contract.functions))
    with pytest.raises(ValueError, match="are each needed to establish the other"):
        ComponentContract.from_mapping(wrong.to_dict())


@pytest.mark.parametrize("name, scope, last, owner", [
    ("net::Ring<a::B>::~Ring", "net::Ring<a::B>", "~Ring", "net::Ring<a::B>"),
    ("net::Ring<a::B>::Ring<int>", "net::Ring<a::B>", "Ring<int>", "net::Ring<a::B>"),
    ("net::Ring::operator<", "net::Ring", "operator<", None),
    ("app::(anonymous namespace)::Guard::Guard", "app::(anonymous namespace)::Guard", "Guard",
     "app::(anonymous namespace)::Guard"),
    ("net::parse", "net", "parse", None),
    ("main", "", "main", None),
])
def test_the_class_of_a_compiled_function_is_read_from_its_name(name: str, scope: str, last: str,
                                                              owner: str | None) -> None:
    assert (split_name(name), constructed_class(name)) == ((scope, last), owner)


def test_a_difference_applies_through_an_assumption_a_file_or_always() -> None:
    def applies(assumptions: tuple[str, ...] = (), paths: tuple[str, ...] = ()) -> bool:
        return BuildDifference("d", "One.", "Two.", assumptions, paths).affects(
            ("caller-length", "model:one-thread:parse"), ("src/net/packet.cpp",))

    assert applies()
    assert applies(("caller-length",)) and applies(("model:one-thread",)) and applies(paths=("src/net",))
    assert not applies(("model:one",)) and not applies(paths=("src/ne",)) and not applies(("other",), ("src/other",))


@pytest.mark.parametrize("compared, inconclusive, level", [(51, 49, True), (50, 50, False), (1, 499, False)])
def test_most_inputs_have_to_be_judged_before_a_model_counts_as_tested(compared: int, inconclusive: int,
                                                                      level: bool) -> None:
    record = Target().state.correspondences["parse"]
    assert record.tested is not None
    raw = record.to_dict()
    raw["tested"] |= {"compared": compared, "agreed": compared, "agreed_errors": [],
                      "inconclusive": [{"reason": "It compares pointers into two objects.", "cases": inconclusive}]}
    if level:
        assert closed(FunctionCorrespondence.from_mapping(raw)).level is V.CorrespondenceLevel.TESTED
    else:
        with pytest.raises(ValueError):
            FunctionCorrespondence.from_mapping(raw)


def test_a_manifest_without_unchecked_limits_differs_from_one_that_found_none() -> None:
    manifest = Target().manifest
    rows = {row.function_id: row for row in manifest.functions}
    limits = (UncheckedLimit(PATH, 7, None, V.LimitAccess.ADDRESS, CallPlace(None, None)),
              UncheckedLimit(None, None, None, V.LimitAccess.WRITE, None))

    def read(found: tuple[UncheckedLimit, ...] | None) -> tuple[UncheckedLimit, ...] | None:
        given = replace(manifest, functions=tuple({**rows, "parse": replace(
            rows["parse"], unchecked_limits=found, unchecked_elements=None)}.values()))
        (written,) = (row for row in given.to_dict()["functions"] if row["function_id"] == "parse")
        assert ("unchecked_limits" in written) is (found is not None)
        row = closed(given).function("parse")
        assert row is not None
        return row.unchecked_limits

    assert read(None) is None and read(()) == () and read(limits) == limits


@pytest.mark.parametrize("limits, message", [
    ([{"source_path": PATH, "line": None}], "source_path and line are given together"),
    ([{"source_path": None, "line": None, "column": 3}], "column requires a line"),
    ([{"called_from": {"source_path": None, "line": 3}}], "source_path and line are given together"),
    ([{}, {}], "must not contain duplicates"),
])
def test_an_unchecked_limit_names_a_whole_place_once(limits: list[dict[str, Any]], message: str) -> None:
    raw = Target().manifest.to_dict()
    place = {"source_path": PATH, "line": 7, "column": None, "access": "write", "called_from": None}
    raw["functions"][0]["unchecked_limits"] = [{**place, **row} for row in limits]
    with pytest.raises(ValueError, match=message):
        ModelManifest.from_mapping(raw)


def with_elements(limits: list[dict[str, Any]] | None, elements: list[dict[str, Any]] | None) -> dict[str, Any]:
    raw = Target().manifest.to_dict()
    raw["functions"][0] |= {"unchecked_limits": limits, "unchecked_elements": elements}
    return raw


PLACE = {"source_path": PATH, "line": 7, "column": None, "access": "write", "called_from": None}


@pytest.mark.parametrize("field", ["unchecked_elements", "unchecked_use"])
@pytest.mark.parametrize("places", [None, [], [PLACE, {**PLACE, "line": 8}]], ids=["nobody-looked", "none", "two"])
def test_a_manifest_that_does_not_say_differs_from_one_that_found_none(
    field: str, places: list[dict[str, Any]] | None) -> None:
    raw = Target().manifest.to_dict()
    raw["functions"][0][field] = places
    read = closed(ModelManifest.from_mapping(raw))
    assert (field in read.to_dict()["functions"][0]) is (places is not None)
    assert getattr(read.functions[0], field) == (
        None if places is None else tuple(UncheckedLimit.from_mapping(row, "") for row in places))


@pytest.mark.parametrize("limits, elements, message", [
    ([], [PLACE, PLACE], "unchecked_elements must not contain duplicates"),
    ([PLACE], [PLACE], "must not repeat unchecked_limits"),
    (None, [], "unchecked_elements requires unchecked_limits"),
], ids=["twice", "in-both-lists", "alone"])
def test_an_unchecked_element_is_listed_once(
    limits: list[dict[str, Any]] | None, elements: list[dict[str, Any]], message: str
) -> None:
    with pytest.raises(ValueError, match=message):
        ModelManifest.from_mapping(with_elements(limits, elements))


@pytest.mark.parametrize("found", [None, False, True])
def test_a_manifest_says_whether_anybody_looked_for_stored_pointers(found: bool | None) -> None:
    manifest = Target().manifest
    first, *others = manifest.functions
    given = replace(manifest, functions=(replace(first, uses_stored_pointers=found), *others))
    written = given.to_dict()["functions"][0]
    assert written.get("uses_stored_pointers") is found and ("uses_stored_pointers" in written) is (found is not None)
    assert closed(given).functions[0].uses_stored_pointers is found
    assert ModelManifest.from_mapping({**given.to_dict(), "functions": [
        {**written, "uses_stored_pointers": found}, *given.to_dict()["functions"][1:]]}) == given


@pytest.mark.parametrize("answer", [False, True])
def test_stored_pointers_are_only_known_of_a_function_with_a_model(answer: bool) -> None:
    raw = Target().manifest.to_dict()
    row = raw["functions"][0]
    row.update(status="not_modeled", model_symbol=None, model_sha256=None, result_type=None,
               not_modeled_reason="inline_assembly", not_modeled_detail="asm at line 3",
               unchecked_limits=None, unchecked_elements=None, unchecked_use=None, uses_stored_pointers=answer)
    with pytest.raises(ValueError, match="uses_stored_pointers requires a model"):
        ModelManifest.from_mapping(raw)


OWN = {"parameter": "n", "size": 12}


def with_objects(rows: list[dict[str, Any]], name: str = "own_objects") -> dict[str, Any]:
    raw = Target().manifest.to_dict()
    raw["functions"][0][name] = rows
    return raw


@pytest.mark.parametrize("name", ["own_objects", "object_sizes"])
def test_the_objects_behind_parameters_are_kept(name: str) -> None:
    assert name not in str(Target().manifest.to_dict())
    assert getattr(closed(ModelManifest.from_mapping(with_objects([OWN], name))).functions[0], name) == (OwnObject("n", 12),)


@pytest.mark.parametrize("name", ["own_objects", "object_sizes"])
@pytest.mark.parametrize("rows, message", [
    ([OWN, {**OWN, "size": 8}], "NAME"),
    ([{**OWN, "parameter": "other"}], "must name parameters of the model"),
    ([{**OWN, "size": 0}], "size"),
    ([], "NAME"),
])
def test_an_object_belongs_to_one_parameter(rows: list[dict[str, Any]], message: str, name: str) -> None:
    with pytest.raises(ValueError, match=message.replace("NAME", name)):
        ModelManifest.from_mapping(with_objects(rows, name))


def test_an_own_object_requires_a_list_of_limits() -> None:
    raw = with_objects([OWN])
    del raw["functions"][0]["unchecked_limits"], raw["functions"][0]["unchecked_elements"]
    with pytest.raises(ValueError, match="own_objects requires unchecked_limits"):
        ModelManifest.from_mapping(raw)


MEMBER = {"name": "_M_payload.u", "source_type": "int", "offset": 4, "size": 4, "variant": False}
LAYOUT = {"parameter": None, "size": 8, "members": [MEMBER]}


def in_registers(result: str, layouts: list[dict[str, Any]] | None) -> dict[str, Any]:
    raw = Target().manifest.to_dict()
    raw["functions"][0]["result_type"] = result
    if layouts is not None:
        raw["functions"][0]["registers"] = layouts
    return raw


def test_the_members_of_a_structure_in_a_register_are_kept() -> None:
    assert "registers" not in str(Target().manifest.to_dict())
    manifest = closed(ModelManifest.from_mapping(in_registers("Held 8", [LAYOUT])))
    assert manifest.functions[0].registers == (
        RegisterLayout(None, 8, (RegisterMember("_M_payload.u", "int", 4, 4, False),)),)


ONCE = "must describe each parameter and result of type Held once"


@pytest.mark.parametrize("result, layouts, message", [
    ("Held 8", None, ONCE),
    ("Held 4", [LAYOUT], ONCE),
    ("BitVec 64", [LAYOUT], ONCE),
    ("Held 8", [LAYOUT, LAYOUT], ONCE),
    ("Held 8", [LAYOUT, {**LAYOUT, "parameter": "other"}], ONCE),
    ("Held 8", [{**LAYOUT, "members": [{**MEMBER, "offset": 5}]}], "must lie inside the register"),
    ("Held 8", [{**LAYOUT, "members": [MEMBER, MEMBER]}], "must not contain duplicates"),
    ("BitVec 64", [], "registers"),
])
def test_a_structure_in_a_register_is_described_completely(
        result: str, layouts: list[dict[str, Any]] | None, message: str) -> None:
    with pytest.raises(ValueError, match=message):
        ModelManifest.from_mapping(in_registers(result, layouts))
