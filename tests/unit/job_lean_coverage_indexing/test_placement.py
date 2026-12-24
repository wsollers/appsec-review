"""Where a function of the target is in the built files, and what is said when that is not clear."""
from __future__ import annotations

from types import SimpleNamespace

import pytest

from appsec_review.lean.coverage.binaries import ARCHIVE, Binary, BinaryEvidence, DebugFunction, IMAGE, OBJECT
from appsec_review.lean.coverage.placement import Matcher, Wanted, unlisted
from appsec_review.lean.coverage.programs import program_rows
from appsec_review.lean.determination.component import Program

PATH = "src/packet.cpp"
PARSE = "_ZN3net5parseEPKhm"


def wanted(name: str = PARSE, unit: str | None = None, path: str | None = PATH) -> Wanted:
    return Wanted(name, unit, "net::parse", path, 11, 20)


def debug(name: str = PARSE, *, path: str | None = PATH, unit: str | None = PATH, start: int = 0x1000,
          code: bool = True, inlined=()) -> DebugFunction:
    return DebugFunction(name, name.startswith("_Z"), "net::parse", ((start, start + 0x40),) if code else (), path, 11,
                         unit, "exact", f"debug:{name}:{unit}:{start}", None, inlined)


def built(symbols=(), functions=(), *, objects=((PATH, (PARSE,)),), debug_state: str = "usable",
          table: str = "complete", linked: bool = True) -> BinaryEvidence:
    """One program and the object files that were linked into it."""
    program = Binary("p" * 64, "server", IMAGE, "pie_executable", "build-1", symbol_table=table, debug=debug_state)
    for name, kind, address in symbols:
        program.symbols[name].append((kind, address))
    for row in functions:
        program.functions[row.name].append(row)
    rows = {program.sha256: program}
    for number, (unit, names) in enumerate(objects):
        row = Binary(str(number) * 64, f"{unit}.o", OBJECT, "object", symbol_table="complete", debug="usable", unit=unit,
                     linked_into={program.sha256} if linked else set())
        for name in names:
            row.symbols[name].append(("T", 0))
        rows[row.sha256] = row
    return BinaryEvidence(rows, commands=True)


def answer(evidence: BinaryEvidence, item: Wanted):
    row = Matcher(evidence).place(item)
    [reason] = row.elsewhere.values() if not row.found else [row.found[0].reason]
    return row.status, reason, row.found[0].source_check if row.found else None


@pytest.mark.parametrize("evidence, item, expected", [
    # Debug information names the function, its file and its code.
    (built([(PARSE, "T", 0x1000)], [debug()]), wanted(), ("in_binary", None, "debug_information")),
    # Only the build record says where the plain name came from.
    (built([("parse", "T", 0x1000)], objects=((PATH, ("parse",)),), debug_state="none"), wanted("parse"),
     ("in_binary", None, "build_record")),
    # A unique C++ name in the symbol table, and nothing about its source.
    (built([(PARSE, "T", 0x1000)], objects=(), debug_state="none"), wanted(), ("in_binary", None, "none")),
    # The compiler kept only a copy of the function that it changed.
    (built([(PARSE + ".part.0", "t", 0x1000)]), wanted(), ("in_binary", "only_a_copy_the_compiler_changed", "none")),
    (built((), [debug(code=False, inlined=(("main", ((0x2000, 0x2010),)),))]), wanted(),
     ("inlined_only", None, "none")),
])
def test_found(evidence, item, expected) -> None:
    assert answer(evidence, item) == expected


@pytest.mark.parametrize("evidence, item, reason", [
    # The same plain name in a program, but nothing says that it is this function.
    (built([("parse", "T", 0x1000)], objects=()), wanted("parse"), "only_a_plain_name_matches"),
    (built([("parse", "T", 0x1000)], objects=((PATH, ("parse",)), ("src/other.cpp", ("parse",)))), wanted("parse"),
     "only_a_plain_name_matches"),
    (built([("helper", "t", 0x1000), ("helper", "t", 0x1100)], objects=()), wanted("helper", PATH),
     "several_functions_with_this_name"),
    (built([(PARSE, "T", 0x1000)], [debug(path="src/copy.cpp")]), wanted(), "source_disagrees"),
    (built([("parse", "T", 0x1000)], [debug("parse", path=None)], objects=()), wanted("parse"),
     "only_a_plain_name_matches"),
    (built([("_ZN3net6BufferC2Ev", "T", 0x1000)]), wanted("_ZN3net6BufferC1Ev"),
     "another_form_of_this_constructor_or_destructor_is_there"),
    (built(table="missing"), wanted(), "no_complete_symbol_table"),
    (built(debug_state="limited"), wanted(), "no_complete_debug_information"),
    (built((), [debug(code=False)]), wanted(), "named_in_debug_information_without_an_address"),
    (built(objects=(("third_party/z/z.cpp", ()),)), wanted(path="third_party/z/z.cpp"),
     "inlining_of_third_party_code_is_not_indexed"),
])
def test_unclear(evidence, item, reason) -> None:
    status, why, _source = answer(evidence, item)
    assert (status, why) == ("unclear", reason)


@pytest.mark.parametrize("evidence, item, reason", [
    (built(), wanted(), "not_there"),
    (built(objects=(("src/other.cpp", ()),)), wanted(), "not_linked"),
    # The program has the version of another file, by its debug information and by the build record.
    (built([("helper", "t", 0x1000)], [debug("helper", path="src/other.cpp", unit="src/other.cpp")],
           objects=(("src/other.cpp", ("helper",)),)), wanted("helper", PATH), "another_version_is_there"),
])
def test_in_no_program(evidence, item, reason) -> None:
    assert answer(evidence, item) == ("in_no_binary", reason, None)


def test_without_a_program_nothing_was_checked() -> None:
    only = Binary("a" * 64, "libnet.a", ARCHIVE, "archive")
    assert Matcher(BinaryEvidence({only.sha256: only})).place(wanted()).status == "not_checked"


def test_one_unclear_program_keeps_no_binary_from_being_said() -> None:
    evidence = built()
    evidence.binaries["q" * 64] = Binary("q" * 64, "tool", IMAGE, "executable", symbol_table="missing")
    row = Matcher(evidence).place(wanted())
    assert row.status == "unclear" and sorted(row.elsewhere.values()) == ["no_complete_symbol_table", "not_there"]


def test_every_separately_compiled_version_is_counted() -> None:
    header = "include/packet.h"
    evidence = built([(PARSE, "W", 0x1000)], [debug(path=header)],
                     objects=((PATH, (PARSE,)), ("src/other.cpp", (PARSE,)), ("src/main.cpp", ())))
    row = Matcher(evidence).place(wanted(path=header))
    assert row.status == "in_binary" and {item.unit for item in row.compiled} == {PATH, "src/other.cpp"}
    one = Matcher(evidence).place(wanted(unit=PATH, path=header))
    assert [item.unit for item in one.compiled] == [PATH]


def test_functions_the_inventory_does_not_list() -> None:
    evidence = built((), [debug(), debug("_ZN3net5extraEv", start=0x2000), debug("main", path="src/main.cpp"),
                          debug("main", path=PATH, start=0x3000), debug("lost", path=None), debug("gone", code=False)])
    rows, unknown = unlisted(evidence, frozenset({PARSE, "main"}), frozenset({(PARSE, PATH), ("main", "src/main.cpp")}))
    # A second ``main`` is another function, although the name is in the inventory.
    assert set(rows) == {("_ZN3net5extraEv", PATH), ("main", PATH)} and unknown == 1


@pytest.mark.parametrize(("debug_state", "check"), [("usable", "debug_information"), ("none", "build_record")])
def test_a_program_is_found_by_the_file_that_was_compiled(debug_state: str, check: str) -> None:
    """The text of ``main`` can be in a header that several programs include."""
    rows = [debug("main", path="src/common.h", unit="src/store.cpp")] if debug_state == "usable" else []
    evidence = built([("main", "T", 0x1000)], rows, objects=(("src/store.cpp", ("main",)),), debug_state=debug_state)
    contract = SimpleNamespace(programs=[Program(name, f"src/{name}.cpp", True, None) for name in ("store", "load")])
    gaps: list[str] = []
    store, load = program_rows("tools", contract, {}, Matcher(evidence),
                               SimpleNamespace(gap=lambda *row: gaps.append(row[1])))
    assert [file["binary"] for file in store["files"]] == ["server"] and not load["files"] and gaps == ["tools/load"]
    assert answer(evidence, Wanted("main", "src/store.cpp", "main", None, None, None)) == ("in_binary", None, check)
