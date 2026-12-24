"""Code outside the target, code nobody wrote, and comparisons that settle nothing."""
from __future__ import annotations

from dataclasses import replace
from typing import Any

import pytest

from appsec_review.lean.determination import vocabulary as V
from appsec_review.lean.determination.acceptance import check_determination
from appsec_review.lean.determination.changes import diff_inventories, rebind_contract
from appsec_review.lean.determination.identity import OutsideSource, SourceLocation
from appsec_review.lean.determination.inventory import CallGraph, CodeLines, Dependency, FunctionFingerprint
from appsec_review.lean.determination.model import (
    FunctionCorrespondence,
    InconclusiveCases,
    check_manifest,
)
from appsec_review.lean.determination.tracing import (
    follow_claim,
    functions_at,
    why_unclear,
    trace_function,
)
from tests.unit.lean_determination.examples import (
    CLAIM_PLACE,
    FUNCTIONS,
    PATH,
    RECV,
    Target,
    claim,
    closed,
    freeze,
    function,
    refuted,
    sha,
)

IMAGE = OutsideSource("build image", sha("image"))
HEADER = "usr/include/c++/13/vector"


def hidden(name: str, **changes: Any) -> FunctionFingerprint:
    """A compiler-generated function without a source line, linked as ``generated``."""
    return function("generated", 1, name, qualified_name=name, start_line=None, end_line=None,
                    compiler_generated=True, **changes)


def problems(target: Target, place: SourceLocation) -> tuple[str, ...]:
    row = claim(target, locations=(place,))
    proposition = freeze(target, row)
    return check_determination(refuted(target, row, proposition), row, proposition, target.checked(row, proposition))


def test_outside_code_is_a_dependency_but_never_target_code() -> None:
    at = function("vector_at", 12, "at", source_path=HEADER, outside=IMAGE)
    old = Target(functions=(FUNCTIONS[0], replace(FUNCTIONS[1], callees=("read_u16", "vector_at")), FUNCTIONS[2], at))
    new = old.changed("two", replace(at, representation_sha256=sha("newer header")))
    assert functions_at(SourceLocation(HEADER, 14), old.graph) == set()
    assert functions_at(SourceLocation(HEADER, function="vector_at"), old.graph) == set()
    rows = {row.key: row for row in diff_inventories(old.graph, new.graph)}
    assert (rows["vector_at"].in_target, rows["vector_at"].change) == (False, V.FunctionChangeKind.CHANGED)
    assert (rows["parse"].in_target, rows["parse"].causes) == (True, (V.ChangeCause.CALLEE,))
    same_path = Target(functions=(*FUNCTIONS, function("clash", 12, "clash", outside=IMAGE)))
    assert functions_at(CLAIM_PLACE, same_path.graph) == {"parse"}


def test_target_code_that_moves_outside_is_neither_present_nor_removed() -> None:
    old = Target()
    for replacement in (function("parse", 11, "parse", ("read_u16",), source_path=HEADER, outside=IMAGE),
                        function("lib_parse", 11, "parse", ("read_u16",), source_path=HEADER, outside=IMAGE)):
        new = old.changed("two", function("serve", 21, "serve", (replacement.key,)), replacement, removed=("parse",))
        assert trace_function("parse", old.graph, new.graph).status is V.TraceStatus.UNKNOWN
        assert follow_claim(claim(old), old.graph, new.graph).status is V.TraceStatus.UNKNOWN
        assert rebind_contract(old.contract, new.graph, {}).missing_functions == ("parse",)


def test_function_in_two_compiled_versions_is_reported_as_present() -> None:
    old = Target()
    versions = tuple(function("parse", 12, "parse", ("read_u16",), unit=unit) for unit in ("src/a.cpp", "src/b.cpp"))
    new = Target(functions=(FUNCTIONS[0], *versions, function("serve", 22, "serve", (versions[0].key,))))
    moved = rebind_contract(old.contract, new.graph, {})
    assert (moved.missing_functions, moved.several_versions) == ((), ("parse",))
    found = moved.contract.function("parse")
    assert found is not None and found.start_line == 12


def test_a_library_function_compiled_into_the_program_is_measured_in_the_inventory() -> None:
    at = function("vector_at", 12, "at", source_path=HEADER, outside=IMAGE)
    old = Target(functions=(*FUNCTIONS, at))
    now = old.graph.digest(V.DependencyKind.FUNCTION_CLOSURE, "vector_at")
    entries = replace(RECV, assumption_id="vector-entries", ends_by_exception=False, describes=(
        Dependency(V.DependencyKind.LIBRARY, "vector_at", now),))
    contract = replace(old.contract, assumptions=(*old.contract.assumptions, entries))

    def moved(graph: CallGraph) -> tuple[tuple[str, ...], str | None]:
        got = rebind_contract(contract, graph, {})
        row = got.contract.assumption("vector-entries")
        assert row is not None
        return tuple(item.assumption_id for item in got.changed_assumptions), row.describes[0].sha256

    assert now is not None and moved(old.graph) == ((), now)
    newer = old.changed("two", replace(at, representation_sha256=sha("newer header"))).graph
    changed, digest = moved(newer)
    assert changed == ("vector-entries",) and digest not in (None, now)
    assert digest == newer.digest(V.DependencyKind.FUNCTION_CLOSURE, "vector_at")
    assert moved(old.changed("three", removed=("vector_at",)).graph) == (("vector-entries",), None)


def test_a_library_function_outside_the_program_needs_a_measured_digest() -> None:
    target = Target()
    contract = replace(target.contract, assumptions=(*target.contract.assumptions, RECV))
    same = {("library", "recv"): sha("libnet")}
    assert rebind_contract(contract, target.graph, same).contract.assumption(RECV.assumption_id) == RECV
    for measured, digest in (({}, None), ({("library", "recv"): sha("libnet 2")}, sha("libnet 2"))):
        got = rebind_contract(contract, target.graph, measured)
        row = got.contract.assumption(RECV.assumption_id)
        assert [item.assumption_id for item in got.changed_assumptions] == [RECV.assumption_id]
        assert row is not None and row.describes[0].sha256 == digest


def test_a_library_function_behind_a_described_one_needs_a_call_of_it() -> None:
    row = replace(RECV, describes=(Dependency(V.DependencyKind.FUNCTION_CLOSURE, "parse", None), *RECV.describes))
    measured = {("library", "recv"): sha("libnet")}

    def pin(*functions: FunctionFingerprint) -> str | None:
        target = Target(functions=functions)
        contract = replace(target.contract, assumptions=(*target.contract.assumptions, row))
        got = rebind_contract(contract, target.graph, measured).contract.assumption(RECV.assumption_id)
        assert got is not None and got.describes[0].sha256 is not None
        return got.describes[1].sha256

    read, parse, serve = FUNCTIONS
    other = function("other", 31, "other", external_callees=("recv",))
    assert pin(replace(read, external_callees=("recv",)), parse, serve) == sha("libnet"), "parse calls read_u16"
    assert pin(read, parse, serve, other) is None, "only code elsewhere calls it"
    through_a_pointer = replace(parse, has_indirect_calls=True)
    assert pin(read, through_a_pointer, serve, other) is None
    assert pin(read, through_a_pointer, serve, replace(other, address_taken=True)) == sha("libnet")


def test_outside_code_cannot_be_in_a_contract() -> None:
    target = Target()
    rows = tuple(replace(row, outside=IMAGE) if row.function_id == "parse" else row for row in target.manifest.functions)
    assert check_manifest(replace(target.manifest, functions=rows), target.contract) == (
        "contract function parse is not target code",)


@pytest.mark.parametrize("changes, message", [
    ({"start_line": None, "end_line": None}, "unless the function is compiler-generated"),
    ({"end_line": None}, "must be given with start_line"),
    ({"compiler_generated": True, "source_path": None}, "source_path is required"),
    ({"compiler_generated": True, "source_path": None, "start_line": None, "end_line": None, "outside": IMAGE},
     "source_path is required"),
])
def test_only_a_generated_function_may_lack_a_place(changes: dict[str, Any], message: str) -> None:
    with pytest.raises(ValueError, match=message):
        Target(functions=(*FUNCTIONS, replace(function("extra", 40, "extra"), **changes))).graph
    closed(Target(functions=(*FUNCTIONS, hidden("extra", source_path=None))).graph.inventory)


@pytest.mark.parametrize("place, extra, uncertain", [
    (SourceLocation(PATH, 14), hidden("Packet::Packet"), False),
    (SourceLocation(PATH, 14), hidden("parse(int)::Local::Local"), True),
    (SourceLocation(PATH, 14, function="parse"), hidden("parse::Local::Local"), False),
    (SourceLocation(PATH, 9, 12), hidden("Packet::Packet"), True),
    (SourceLocation(PATH, 9, 12), hidden("Packet::Packet", source_path=None), True),
    (SourceLocation(PATH, 9, 12), hidden("Packet::Packet", source_path="src/other.cpp"), False),
    (SourceLocation(PATH, 9, 12), hidden("Packet::Packet", source_path=HEADER, outside=IMAGE), False),
])
def test_when_a_location_may_be_in_generated_code(place: SourceLocation, extra: FunctionFingerprint,
                                                  uncertain: bool) -> None:
    assert (why_unclear(place, Target(functions=(*FUNCTIONS, extra)).graph) is not None) is uncertain


#: An inventory that lists the code functions have outside their own lines.
LISTED = function("made", 41, "made", code_elsewhere=(CodeLines(PATH, 60, 60),))


@pytest.mark.parametrize("name, changes, uncertain", [
    ("__clang_call_terminate", {}, False),
    ("_ZTW6logger", {}, False),
    ("_GLOBAL__sub_I_parse.cpp", {}, False),
    ("__cxx_global_var_init.3", {}, False),
    ("__cxx_global_var_init.3", {"code_elsewhere": (CodeLines(PATH, 5, 6), CodeLines(PATH, 14, 14))}, True),
    ("__cxx_global_var_init.3", {"code_elsewhere": (CodeLines(PATH, 13, 14),)}, False),
    ("__cxx_global_var_init.3", {"code_elsewhere": (CodeLines(PATH, 5, 6), CodeLines(HEADER, 14, 14))}, False),
    ("made_by_a_compiler_nobody_knows", {}, True),
])
def test_only_a_function_whose_code_has_no_known_place_makes_a_short_location_unclear(
        name: str, changes: dict[str, Any], uncertain: bool) -> None:
    short, extra = replace(FUNCTIONS[0], start_line=12, end_line=12), hidden(name, linkage_name=name, **changes)
    place = SourceLocation(PATH, 12)
    assert (why_unclear(place, Target(functions=(short, extra, LISTED)).graph) is not None) is uncertain
    assert why_unclear(replace(place, function="read_u16"), Target(functions=(short, extra, LISTED)).graph) is None


@pytest.mark.parametrize("written, reported, same", [
    ("(anonymous namespace)::connect_in_progress", "connect_in_progress", True),
    ("(anonymous namespace)::connect_in_progress", "in_progress", False),
    ("net::Server::port", "Server::port", True),
    ("net::Server::port", "Server::port() const", True),
    ("net::Server::port", "Client::port", False),
    ("net::Server::port", "Server", False),
    ("Box<std::pair<int, long> >::put", "Box::put", True),
    ("Box<int>::put", "Box<T>::put(const T &, int)", True),
    ("Row::operator()", "Row::operator()(int) const", True),
    ("Row::operator<", "operator<", True),
    ("Row::operator<", "Row::operator<=", False),
    ("Row::operator bool", "Row::operator bool() const", True),
    ("parse::(unnamed)::operator()", "parse", False),
])
def test_a_name_may_leave_out_what_reports_leave_out(written: str, reported: str, same: bool) -> None:
    target = Target(functions=(replace(FUNCTIONS[0], qualified_name=written, start_line=12, end_line=12),))
    why = why_unclear(SourceLocation(PATH, 12, function=reported), target.graph)
    assert why == (None if same else f"no compiled function there is called {reported}")


def test_a_location_that_is_unclear_is_not_followed_into_a_later_version() -> None:
    old = Target()
    short = Target(functions=(FUNCTIONS[0], replace(FUNCTIONS[1], start_line=12, end_line=12), FUNCTIONS[2]))
    for target, name, status in ((old, "other", V.TraceStatus.PRESENT), (short, "other", V.TraceStatus.UNKNOWN),
                                 (short, "parse", V.TraceStatus.PRESENT)):
        row = claim(target, locations=(SourceLocation(PATH, 12, function=name),))
        assert follow_claim(row, target.graph, target.changed("two").graph).status is status


def test_code_compiled_into_a_function_is_found_outside_its_own_lines() -> None:
    values = CodeLines(PATH, 14, 15)
    target = Target(functions=(*FUNCTIONS, function("made", 41, "made", code_elsewhere=(values,)),
                               hidden("Packet::Packet", code_elsewhere=(replace(values, end_line=14),))))
    assert functions_at(SourceLocation(PATH, 14), target.graph) == {"parse", "made", "generated"}
    assert functions_at(SourceLocation(PATH, 12, 14), target.graph) == {"parse", "made", "generated"}
    assert functions_at(SourceLocation(PATH, 15), target.graph) == {"parse", "made"}
    assert functions_at(SourceLocation(PATH, 16), target.graph) == {"parse"}
    assert functions_at(SourceLocation("src/other.cpp", 14), target.graph) == set()
    assert why_unclear(SourceLocation(PATH, 14), target.graph) is None
    assert problems(target, SourceLocation(PATH, 14)) == (f"the proof does not cover all code at {PATH}:14",)
    assert problems(target, SourceLocation(PATH, 16)) == ()


def test_an_inventory_lists_code_elsewhere_once_and_only_if_there_is_any() -> None:
    values = (CodeLines(PATH, 1, 2), CodeLines(PATH, 60, 60), CodeLines(HEADER, 44, 44))
    row = function("made", 41, "made", code_elsewhere=values)
    inventory = closed(Target(functions=(*FUNCTIONS, row)).graph.inventory)
    assert inventory.functions[3] == row and row.own_digest == replace(row, code_elsewhere=()).own_digest
    assert [("code_elsewhere" in item) for item in inventory.to_dict()["functions"]] == [False, False, False, True, False]
    for wrong, message in (((values[0], CodeLines(PATH, 2, 3)), "a line twice"), ((CodeLines(PATH, 50, 51),), "a line twice"),
                           ((CodeLines(PATH, 9, 8),), "precedes start_line")):
        with pytest.raises(ValueError, match=message):
            Target(functions=(*FUNCTIONS, replace(row, code_elsewhere=wrong))).graph


def test_one_line_may_hold_a_function_and_generated_code() -> None:
    one_line = replace(FUNCTIONS[1], start_line=14, end_line=14)
    target = Target(functions=(FUNCTIONS[0], one_line, FUNCTIONS[2], hidden("Packet::Packet")))
    assert problems(target, SourceLocation(PATH, 14)) == (f"the proof does not cover all code at {PATH}:14",)
    assert problems(target, SourceLocation(PATH, 14, function="parse")) == ()


def test_a_generated_function_is_covered_only_by_name_and_only_when_proven() -> None:
    generated = replace(hidden("read_u16"), linkage_name="read_u16")
    target = Target(functions=(generated, *FUNCTIONS[1:]))
    assert functions_at(SourceLocation(PATH, 4), target.graph) == set()
    assert functions_at(SourceLocation(PATH, 4, function="read_u16"), target.graph) == {"read_u16"}
    unproven = Target(functions=(*FUNCTIONS, hidden("Packet::~Packet")))
    place = SourceLocation(PATH, 14, function="Packet::~Packet")
    assert functions_at(place, unproven.graph) == {"parse", "generated"}
    assert problems(unproven, place) == (f"the proof does not cover all code at {PATH}:14",)


def test_a_location_that_names_another_function_needs_both_covered() -> None:
    place = SourceLocation(PATH, 14, function="serve")
    assert functions_at(place, Target().graph) == {"parse", "serve"}
    assert problems(Target(), place) == (f"the proof does not cover all code at {PATH}:14",)


def test_a_lambda_inside_the_claimed_lines_moves_with_the_function_around_it() -> None:
    inner = function("operator", 14, "lambda", qualified_name="parse::(anonymous class)::operator()", end_line=15)
    old = Target(functions=(*FUNCTIONS, inner))
    row = claim(old, locations=(SourceLocation(PATH, 11, 20, function="parse"),))
    same = follow_claim(row, old.graph, old.changed("two").graph)
    assert same.claim.content_sha256 == row.content_sha256
    assert same.functions == ("operator", "parse")
    moved = old.changed("two", replace(FUNCTIONS[1], start_line=31, end_line=40),
                        replace(inner, start_line=34, end_line=35))
    assert follow_claim(row, old.graph, moved.graph).claim.locations == (
        SourceLocation(PATH, 31, 40, function="parse"),)
    edited = old.changed("two", function("parse", 31, "parse again", ("read_u16",)),
                         replace(inner, start_line=34, end_line=35))
    assert follow_claim(row, old.graph, edited.graph).claim.locations == (
        SourceLocation(PATH, function="parse::(anonymous class)::operator()"), SourceLocation(PATH, function="parse"))


def test_code_is_not_called_removed_when_a_generated_function_may_have_held_it() -> None:
    old = Target(functions=(*FUNCTIONS, hidden("Packet::Packet")))
    new = old.changed("two", function("serve", 21, "serve alone"), removed=("parse",))
    spanning = claim(old, locations=(SourceLocation(PATH, 11, 20),))
    inside = claim(old, locations=(SourceLocation(PATH, 14),))
    assert follow_claim(inside, old.graph, new.graph).status is V.TraceStatus.REMOVED
    wider = claim(old, locations=(SourceLocation(PATH, 11, 20), SourceLocation(PATH, 9, 20)))
    assert follow_claim(spanning, old.graph, new.graph).status is V.TraceStatus.REMOVED
    assert follow_claim(wider, old.graph, new.graph).status is V.TraceStatus.UNKNOWN


def _tested(record: FunctionCorrespondence, **changes: Any) -> FunctionCorrespondence:
    assert record.tested is not None
    return replace(record, tested=replace(record.tested, **changes))


def test_inconclusive_comparisons_are_recorded_and_count_as_nothing_else() -> None:
    record = Target().state.correspondences["parse"]
    rows = (InconclusiveCases(V.ModelErrorKind.UNINITIALIZED_READ, 7, "This build does not track padding bytes."),
            InconclusiveCases(V.ModelLimitKind.STEP_LIMIT, 2, "Both sides ran out of steps."),
            InconclusiveCases(None, 39, "The native code read memory it had not written."))
    kept = closed(_tested(record, inconclusive=rows))
    assert kept.level is V.CorrespondenceLevel.TESTED and kept.tested is not None and kept.tested.inconclusive == rows
    with pytest.raises(ValueError, match="do not add up"):
        FunctionCorrespondence.from_mapping(_tested(record, compared=107, inconclusive=rows).to_dict())
    with pytest.raises(ValueError, match="level must be none"):
        FunctionCorrespondence.from_mapping(
            _tested(record, compared=0, agreed=0, agreed_errors=(), inconclusive=rows).to_dict())
