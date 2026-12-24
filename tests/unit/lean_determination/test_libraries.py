"""Shared descriptions of third-party code, and how a contract that names them gets its copy."""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import replace
from typing import Any

import pytest

from appsec_review.lean.determination import vocabulary as V
from appsec_review.lean.determination._fields import plain
from appsec_review.lean.determination.component import ComponentContract, ExternalAssumption
from appsec_review.lean.determination.describing import expand, pin_descriptions
from appsec_review.lean.determination.description_tests import index_tests
from appsec_review.lean.determination.identity import Cost, Dependency, DocumentRef, FileRef
from appsec_review.lean.determination.libraries import (
    BundledLibrary,
    InspectedUse,
    LibraryDescriptions,
    LibraryFunction,
    LibraryLimit,
    LibraryQuestion,
    LibrarySymbol,
    LibraryTerms,
    LibraryType,
    LibraryUse,
    QuestionParameter,
    StandIn,
    TypeSize,
    UnusedName,
)
from appsec_review.lean.determination.library_names import only_library_names
from appsec_review.lean.determination.model import (
    CASE_LIMIT,
    ComparedPlaces,
    Contradiction,
    DescriptionBasis,
    DescriptionTests,
    LinkedLibrary,
    ModelManifest,
    NativeBuild,
    Package,
    ReplacedCalls,
    kept_case,
)
from appsec_review.lean.determination.searching import WantedNames
from tests.unit.lean_determination.examples import PATH, Target, called_by, closed, searching, sha, tool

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
                 (KIND, HAS, SIZE), StandIn(("data/lean/stand_ins/Json.lean",), "Json.possible")),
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
    assert contract.libraries[0].terms == replace(JSON.terms, stand_in=None)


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


HOOK = LibraryLimit("no-hook", "The program sets no parser hook.", "api/hooks", (
    UnusedName("json_set_hook", (InspectedUse("libshop.so.2", sha("libshop"), "It sets one for its own values."),)),))
PLAIN = LibraryLimit("plain-build", "The library was built without its debug mode.", "api/build", ())
LIMITED = replace(JSON, limits=(HOOK, PLAIN), functions=(
    replace(CONTAINS, limits=("no-hook",)), replace(JSON.functions[1], limits=("no-hook", "plain-build"))))
HOOK_ID, PLAIN_ID = "limit:nlohmann-json-3.11.3/no-hook", "limit:nlohmann-json-3.11.3/plain-build"
OWN_NEW = LibraryLimit("no-own-new", "The program does not define its own operator new.", "[new.delete.single]", (), ("_Znwm",))


def limited() -> ComponentContract:
    use = replace(USE, sha256=LIMITED.identity_sha256)
    return closed(expand(replace(Target().contract, libraries=(use,)), {LIMITED.library_id: LIMITED}))


def test_a_limit_of_a_library_becomes_an_assumption_that_its_descriptions_name():
    assert closed(LIMITED) == LIMITED
    rows = {row.assumption_id: row for row in limited().assumptions}
    assert rows["external:json_contains_a"].limits == (HOOK_ID,)
    assert rows["external:json_at"].limits == (HOOK_ID, PLAIN_ID)
    assert [(rows[name].kind, rows[name].not_used) for name in (HOOK_ID, PLAIN_ID)] == [
        (V.AssumptionKind.PROGRAM_CODE, HOOK.not_used), (V.AssumptionKind.ENVIRONMENT, ())]
    assert limited().always_used == described().always_used


def test_a_limit_on_what_a_program_defines_is_searched_too():
    library = replace(JSON, limits=(OWN_NEW,), functions=(replace(CONTAINS, limits=("no-own-new",)), JSON.functions[1]))
    assert closed(library) == library
    use = replace(USE, sha256=library.identity_sha256)
    contract = closed(expand(replace(Target().contract, libraries=(use,)), {library.library_id: library}))
    row = contract.assumption("limit:nlohmann-json-3.11.3/no-own-new")
    assert (row.kind, row.not_used, row.not_defined) == (V.AssumptionKind.PROGRAM_CODE, (), ("_Znwm",))
    assert WantedNames.of((row, *limited().assumptions)) == WantedNames(("json_set_hook",), ("_Znwm",))
    other = replace(library, limits=(replace(OWN_NEW, not_defined=("_Znwm", "_Znam")),))
    assert other.entry_sha256(other.functions[0]) != library.entry_sha256(library.functions[0])
    changed = replace(contract, assumptions=tuple(
        replace(item, not_defined=("_Znam",)) if item is row else item for item in contract.assumptions))
    assert changed.assumption(row.assumption_id).text_sha256 != row.text_sha256
    with pytest.raises(ValueError, match="is not what nlohmann-json-3.11.3 says"):
        ComponentContract.from_mapping(changed.to_dict())


def test_an_assumption_of_the_contract_counts_everywhere_although_a_description_names_it():
    own = ExternalAssumption("own-machine", V.AssumptionKind.ENVIRONMENT, "The machine has one socket.",
                             V.Guarantor.DEPLOYMENT, "The operator.", V.FormalRole.AMBIENT, None, V.AuthorKind.HUMAN, (), ())
    contract = Target(**searching(("server", ()))).contract
    for limits in ((), ("own-machine",)):
        rows = tuple(replace(row, limits=(*row.limits, *limits)) if row.limits else row for row in contract.assumptions)
        assert "own-machine" in closed(replace(contract, assumptions=(*rows, own))).always_used


def test_a_limit_stays_only_while_a_description_that_names_it_is_used():
    manifest = replace(Target().manifest, generated_assumptions=(generated("external:json_contains_a", "first"),))
    contract = pin_descriptions(limited(), manifest)
    assert sorted(row.assumption_id for row in contract.assumptions) == [
        "caller-length", "external:json_contains_a", HOOK_ID]
    manifest = replace(manifest, generated_assumptions=(
        generated("external:json_at", "second", "{ptr, i8} (ptr)"),))
    contract = pin_descriptions(limited(), manifest)
    # A question about the installation is asked again when the code of what needs it changes.
    assert {name: [item.sha256 for item in contract.assumption(name).describes] for name in (HOOK_ID, PLAIN_ID)} == {
        HOOK_ID: [], PLAIN_ID: [sha("second")]}


@pytest.mark.parametrize("change", [
    {"statement": "The program sets no hook."}, {"not_used": (UnusedName("json_set_hook"),)},
    {"not_used": (*HOOK.not_used, UnusedName("json_hook"))}, {"documentation": "a blog"},
], ids=["words", "exception", "name", "source"])
def test_a_judgement_covers_the_limits_that_the_description_names(change: dict[str, Any]):
    changed = replace(LIMITED, limits=(replace(HOOK, **change), PLAIN))
    assert all(changed.entry_sha256(row) != LIMITED.entry_sha256(row) for row in LIMITED.functions)
    other = replace(LIMITED, limits=(HOOK, replace(PLAIN, statement="It was built in release mode.")))
    assert [other.entry_sha256(row) == LIMITED.entry_sha256(row) for row in LIMITED.functions] == [True, False]
    copied = {("source_refs" if key == "documentation" else key): ((value,) if key == "documentation" else value)
              for key, value in change.items()}
    rows = tuple(replace(row, **copied) if row.assumption_id == HOOK_ID else row for row in limited().assumptions)
    with pytest.raises(ValueError, match="is not what nlohmann-json-3.11.3 says"):
        ComponentContract.from_mapping(replace(limited(), assumptions=rows).to_dict())


def test_a_judgement_from_before_a_file_had_limits_still_counts():
    assert [JSON.entry_sha256(row) for row in JSON.functions] == [
        replace(LIMITED, limits=()).entry_sha256(replace(row, limits=())) for row in LIMITED.functions]


def renamed(row: ExternalAssumption) -> ExternalAssumption:
    return replace(row, assumption_id="limit:own") if row.assumption_id == "caller-length" else row


@pytest.mark.parametrize("change, text", [
    (lambda row: replace(row, limits=()), "no description names it"),
    (lambda row: replace(row, kind=V.AssumptionKind.TOOLCHAIN_BEHAVIOR, guarantor=V.Guarantor.TOOLCHAIN)
     if row.assumption_id == PLAIN_ID else row,
     "must be an ambient program_code or environment"),
    (lambda row: replace(row, not_used=()), "requires not_used or not_defined exactly when it is a program_code"),
    (lambda row: replace(row, not_used=HOOK.not_used) if row.assumption_id == PLAIN_ID else row,
     "requires not_used or not_defined exactly when it is a program_code"),
    (lambda row: replace(row, not_defined=("_Znwm",)) if row.assumption_id == PLAIN_ID else row,
     "requires not_used or not_defined exactly when it is a program_code"),
    (lambda row: replace(row, limits=(HOOK_ID,)) if row.assumption_id == "caller-length" else row,
     "must be a library_behavior"),
], ids=["unnamed", "wrong-kind", "no-names", "names-nobody-searches", "definitions-nobody-searches", "limit-of-a-caller"])
def test_a_limit_that_nothing_would_decide_is_refused(
        change: Callable[[ExternalAssumption], ExternalAssumption], text: str):
    contract = limited()
    with pytest.raises(ValueError, match=text):
        ComponentContract.from_mapping(replace(contract, assumptions=tuple(map(change, contract.assumptions))).to_dict())


def test_a_contract_cannot_take_the_id_of_a_limit():
    contract = replace(Target().contract, libraries=(USE,))
    own = replace(contract, assumptions=tuple(map(renamed, contract.assumptions)))
    with pytest.raises(ValueError, match="such IDs are for the limits of libraries"):
        expand(own, {JSON.library_id: JSON})


@pytest.mark.parametrize(("change", "text"), [
    ({"limits": (HOOK,)}, "only in its limits or only in the entries"),
    ({"limits": (HOOK, PLAIN, replace(PLAIN, limit_id="spare"))}, "only in its limits or only in the entries"),
    ({"limits": (HOOK, PLAIN, PLAIN)}, "duplicate"),
    ({"limits": (replace(HOOK, not_used=HOOK.not_used * 2), PLAIN)}, "duplicate"),
    ({"limits": (replace(HOOK, not_defined=("_Znwm", "_Znwm")), PLAIN)}, "duplicate"),
    ({"limits": (replace(HOOK, not_defined=("operator new",)), PLAIN)}, "not_defined"),
], ids=["unknown", "unused", "twice", "name-twice", "definition-twice", "not-a-symbol"])
def test_a_library_file_whose_limits_and_entries_do_not_fit_is_refused(change: dict[str, Any], text: str):
    with pytest.raises(ValueError, match=text):
        LibraryDescriptions.from_mapping(replace(LIMITED, **change).to_dict())


@pytest.mark.parametrize(("change", "text"), [
    ({"functions": (CONTAINS, replace(CONTAINS, entry_id="again"))}, "more than once"),
    ({"terms": replace(JSON.terms, questions=(replace(HAS, parameters=(QuestionParameter("o", "xml"),)),))},
     "unknown types"),
    ({"terms": replace(JSON.terms, questions=(KIND, replace(HAS, result=None)))}, "either result or values"),
    ({"terms": replace(JSON.terms, questions=(replace(KIND, name="json"),))}, "name of another one"),
    ({"terms": replace(JSON.terms, questions=(replace(KIND, name="text"),))}, "name of another one"),
    ({"terms": replace(JSON.terms, stand_in=StandIn(("data/lean/Json.lean",), "Json.possible"))}, "below data/lean/stand_ins"),
], ids=["symbol-twice", "unknown-type", "no-answer", "name-twice", "built-in-name", "stand-in-elsewhere"])
def test_a_library_file_that_cannot_be_read_one_way_is_refused(change, text):
    with pytest.raises(ValueError, match=text):
        LibraryDescriptions.from_mapping(replace(JSON, **change).to_dict())


def test_a_library_file_reads_back_and_its_proof_depends_on_the_sizes_of_the_build():
    assert closed(JSON) == JSON
    assert USE.stand_in_sha256 != replace(USE, sizes=(TypeSize("json", 16, 8),)).stand_in_sha256


def test_a_new_stand_in_makes_no_contract_outdated():
    without = replace(JSON, terms=replace(JSON.terms, stand_in=None))
    assert without.identity_sha256 == JSON.identity_sha256 != replace(JSON, documentation="elsewhere").identity_sha256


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
    basis = DescriptionBasis(sha("has(o, key)"), "packet", "parse", sha("code"), None)
    assert closed(replace(ran, basis=basis)).basis == basis
    assert "unchecked" not in ran.to_dict() and closed(replace(ran, unchecked=("keeps variable(log)",))).passed
    assert closed(replace(ran, undecided=9)).passed and not closed(replace(ran, checked=0, undecided=9)).passed
    skipped = replace(ran, native_build=None, generator=None, seed=None, checked=0, not_covered=0,
                      not_run="It opens a connection.", transcript_sha256=None)
    assert not closed(skipped).passed
    with pytest.raises(ValueError, match="have no calls"):
        DescriptionTests.from_mapping(replace(skipped, checked=1).to_dict())
    with pytest.raises(ValueError, match="have no calls"):
        DescriptionTests.from_mapping(replace(skipped, unchecked=("keeps variable(log)",)).to_dict())


def test_a_tested_function_says_which_calls_were_answered_for_it():
    record = next(iter(Target().state.correspondences.values()))
    row = ReplacedCalls("json_at", "external:json_at", 90, 10)
    one = closed(replace(record, tested=replace(record.tested, replaced=(row,))))
    assert one.tested.replaced == (row,) and "untried" not in one.to_dict()["tested"]["replaced"][0]
    unjudged = replace(record, tested=replace(record.tested, unjudged_controls=("a store is dropped",)))
    assert closed(unjudged).tested.unjudged_controls == ("a store is dropped",)
    assert "unjudged_controls" not in record.to_dict()["tested"], "older records keep their identity"
    several = ReplacedCalls("json_at", None, 0, 10, ("external:json_at", "external:json_at/ab"), ("throws",))
    assert closed(replace(record, tested=replace(record.tested, replaced=(several,)))).tested.replaced == (several,)
    for wrong in (replace(several, assumption_ids=("external:json_at",)), replace(several, assumption_id="external:json_at"),
                  replace(several, recorded=10, chosen=0)):
        with pytest.raises(ValueError):
            type(record).from_mapping(replace(record, tested=replace(record.tested, replaced=(wrong,))).to_dict())
    with pytest.raises(ValueError, match="no assumption describes"):
        type(record).from_mapping(replace(record, tested=replace(
            record.tested, replaced=(replace(row, assumption_id=None),))).to_dict())


def test_a_tested_function_says_which_lines_the_agreed_inputs_reached() -> None:
    record = next(iter(Target().state.correspondences.values()))
    row = ComparedPlaces("src/json.cpp", (3, 4, 9), (4, 12))
    one = closed(replace(record, tested=replace(record.tested, places=(row,), returned=88)))
    assert (one.tested.places, one.tested.returned) == ((row,), 88)
    assert closed(replace(record, tested=replace(record.tested, places=()))).tested.places == (), "no line of the target"
    older = replace(record, tested=replace(record.tested, places=None, written_at=None))
    assert not {"places", "returned", "written_at"} & set(older.to_dict()["tested"]), "older records keep their identity"
    for wrong in ({"places": (replace(row, reached=(4, 3)),)}, {"places": (replace(row, not_reached=(4, 4)),)},
                  {"places": (row, row)}, {"places": (ComparedPlaces("src/json.cpp", (), ()),)},
                  {"places": (replace(row, source_path="/usr/include/string"),)}, {"returned": 89}):
        with pytest.raises(ValueError):
            type(record).from_mapping(replace(record, tested=replace(record.tested, **wrong)).to_dict())


def test_a_contradiction_keeps_its_whole_input_or_says_that_it_has_none() -> None:
    tests = called_by(Target(), "parse")
    (found,) = tests.contradictions
    for case in ("0 7 1 m 1 100000 " + "ab" * 100_000 + " 0 0", None):
        assert closed(replace(tests, contradictions=(replace(found, case=case),))).contradictions[0].case == case
    both = replace(tests, contradictions=(found, replace(found, case=None)))
    record = index_tests((), (both,))[both.basis.description_sha256]
    assert [row.found.case for row in record.contradictions] == [None, found.case]
    lost = [replace(found, case=None, **other) for other in ({}, {"call": 4}, {"clause": "errno"}, {"seen": "result = 2"}, {})]
    assert len(index_tests((), (replace(tests, contradictions=tuple(lost)),))[tests.basis.description_sha256].contradictions) == 4
    assert [kept_case(text) for text in ("case 0 0 0", "case 0\x00", "c" * (CASE_LIMIT + 1))] == ["case 0 0 0", None, None]


#: Real symbols of libstdc++ and what they are: ``regex_match`` of a string, the constructor and the destructor of a regex.
OWN_NAMES = (
    "_ZSt11regex_matchISt11char_traitsIcESaIcEcNSt7__cxx1112regex_traitsIcEEEbRKNS3_12basic_stringIT1_T_T0_EERKNS3_11basic_regexIS7_T2_EENSt15regex_constants15match_flag_typeE",
    "_ZNSt7__cxx1111basic_regexIcNS_12regex_traitsIcEEEC2EPKcNSt15regex_constants18syntax_option_typeE",
    "_ZNSt7__cxx1111basic_regexIcNS_12regex_traitsIcEEED2Ev",
    "_ZNSt6vectorIiSaIiEE9push_backEOi", "json_contains_a")
#: ``Foo``, ``camera::traits``, a comparator given as a function, a lambda, a local class, and names cut off or not known.
PROGRAM_NAMES = (
    "_Z3foov", "_ZNSt6vectorI3FooSaIS0_EE9push_backEOS0_", "_ZNSt7__cxx1111basic_regexIcN6camera6traitsEEC2EOS3_",
    "_ZSt4sortIPiPFbiiEEvT_S3_T0_", "_ZSt4sortIPiZ4mainEUliiE_EvT_S2_T0_", "_ZSt11regex_matchB5cxx113Foov",
    "_ZNSt3mapIiiZ3foovE4less", "_ZNSt6vectorIiSaIiEE9push_ba", "_ZNSt6vectorIiSaIiEE9push_backEOu3foo")


@pytest.mark.parametrize(("symbols", "library"), [(OWN_NAMES, True), (PROGRAM_NAMES, False)], ids=["library", "program"])
def test_symbol_tells_whether_a_type_of_the_program_is_in_it(symbols: tuple[str, ...], library: bool) -> None:
    assert [symbol for symbol in symbols if only_library_names(symbol) is not library] == []


def test_only_a_shared_description_with_limits_says_that_a_call_keeps_every_variable() -> None:
    def file(symbol: str, *limits: str) -> LibraryDescriptions:
        row = LibraryFunction("push", (LibrarySymbol(symbol, "void (ptr, ptr)"),), "It adds a number.", "returns; keeps variables",
                              "vector.modifiers", limits=limits)
        return replace(JSON, limits=(OWN_NEW,) if limits else (), functions=(*JSON.functions, row))

    good = file(OWN_NAMES[-2], "no-own-new")
    assert closed(good) == good
    for row, text in ((file(OWN_NAMES[-2]), "limits must name what keeps"),
                      (file(PROGRAM_NAMES[1], "no-own-new"), "has a type of the program in it")):
        with pytest.raises(ValueError, match=text):
            LibraryDescriptions.from_mapping(row.to_dict())
    own = replace(generated("external:json_at", "at"), lean_expr="returns;  keeps  variables", formal_role=V.FormalRole.HYPOTHESIS)
    with pytest.raises(ValueError, match="only the shared description of a library"):
        ComponentContract.from_mapping(replace(Target().contract, assumptions=(own,)).to_dict())
