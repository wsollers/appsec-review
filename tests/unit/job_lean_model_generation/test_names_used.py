"""Where the programs of a contract use names that the description of a library rules out."""
from __future__ import annotations

from collections.abc import Collection, Sequence
from dataclasses import replace
import json
from pathlib import Path
from typing import Any

import pytest

from appsec_review.lean.determination._fields import plain
from appsec_review.lean.determination.component import ComponentContract
from appsec_review.lean.determination.describing import LIBRARIES_DIR
from appsec_review.lean.determination.inventory import CallGraph
from appsec_review.lean.determination.libraries import (
    LibraryDescriptions, LibraryFunction, LibraryLimit, LibrarySymbol, LibraryTerms, Package, UnusedName,
)
from appsec_review.lean.determination.searching import NameUse, ProgramSearch, WantedNames
from appsec_review.lean.determination.vocabulary import AuthorKind
from appsec_review.lean.extract.capture import CaptureError
from appsec_review.lean.extract.harness import libraries as inside
from appsec_review.lean.extract.inventory import Origins, Program
from appsec_review.lean.extract.names_used import LibraryImports, LinkedFile, NamesUsed
from appsec_review.lean.extract.uncaught import Exceptions
from tests.unit.job_lean_model_generation import fakes
from tests.unit.job_lean_model_generation.fakes import FakeNative
from tests.unit.job_lean_model_generation.test_job import FILES, NAME, Bench, bench, manifest_of  # noqa: F401
from tests.unit.job_lean_model_generation.test_uncaught import STARTS, programs

NAMES = ("setvbuf", "stdout")
TLS = Package("libtls1", "1.2", "pkg:deb/ubuntu/libtls1@1.2")


def search(folder: Path, *lines: str, own: Collection[str] = ("parse",), names: Collection[str] = NAMES,
           libraries: LibraryImports | str | None = None, listed: Sequence[dict[str, Any]] | None = None,
           **more: str) -> tuple[ProgramSearch, ...]:
    """The search of the program in ``a.cpp``, each line of which is one function. ``own`` are the contract's."""
    files = {"a.cpp": "\n".join(lines) + "\n", **{f"{name}.cpp": text for name, text in more.items()}}
    program, graph = fakes.compiled(folder, files)
    contract, code, keys = contract_of(program, graph, own, listed)
    wanted = WantedNames(tuple(names))
    return NamesUsed(code, libraries or fakes.one_library(program, wanted)).searches(contract, wanted, keys)


def contract_of(program: Program, graph: CallGraph, own: Collection[str], listed: Sequence[dict[str, Any]] | None = None,
                ) -> tuple[ComponentContract, Exceptions, dict[str, str]]:
    """A contract with the functions ``own`` of ``a.cpp``, the code behind it, and the inventory key of each function."""
    contract = ComponentContract.from_mapping({
        **fakes.draft(graph, set(own)), "programs": programs("a") if listed is None else listed})
    keys = {row.function_id: next(key for key, have in graph.rows.items() if have.linkage_name == row.linkage_name)
            for row in contract.functions}
    return contract, Exceptions(program, graph, Origins(program.capture.source_root, {"/": fakes.IMAGE})), keys


@pytest.mark.parametrize(("main_path", "uses", "missing"), [
    ("a.cpp", [("setvbuf", "main", "inc/shared.h", 1)], ()),
    ("inc/shared.h", [], ("For this program, the analysed build has no main function in inc/shared.h.",)),
])
def test_a_program_is_named_by_the_file_that_is_compiled(
        tmp_path: Path, main_path: str, uses: list[tuple[str, str, str, int]], missing: tuple[str, ...]) -> None:
    listed = [{**row, "main_path": main_path} for row in programs("a")]
    found, = search(tmp_path, "header main call setvbuf", "parse and 1", listed=listed)
    assert (used(found), found.missing) == (uses, missing)


def used(found: ProgramSearch) -> list[tuple[str, str, str | None, int | None]]:
    return [(row.name, row.user, row.source_path, row.line) for row in found.uses]


@pytest.mark.parametrize(("lines", "expected"), [
    pytest.param(["main call parse", "parse and 1", "never_run call setvbuf"], [], id="code-that-cannot-run"),
    pytest.param(["main call serve", "serve call setvbuf", "parse and 1"], ("serve", 2), id="call"),
    pytest.param(["main and 1", "parse call help", "help call setvbuf"], ("help", 3), id="below-the-component"),
    pytest.param(["main call serve", "serve ir %p = ptrtoint ptr @setvbuf to i64 ; %r = call i32 @setvbuf(i32 1) ; ret i32 0",
                  "parse and 1"], ("serve", 2), id="address"),
    pytest.param(["main call near", "near alias serve", "serve call setvbuf", "parse and 1"], ("serve", 3), id="alias"),
    pytest.param([f"main ir {STARTS}", "run call setvbuf", "parse and 1"], ("run", 2), id="thread"),
    pytest.param(['main ir call void asm "\\09call\\09serve\\0A", ""() ; ret i32 0', "serve call setvbuf", "parse and 1"],
                 ("serve", 2), id="assembly-calls-the-user"),
    pytest.param(['main ir %r = call i32 @"\\01setvbuf"(i32 %x) ; ret i32 %r', 'more top external global ptr', "parse and 1"], ("main", 1),
                 id="asm-label"),
    pytest.param(['main ir call void asm "\\09call\\09setvbuf\\0A", ""() ; ret i32 0', "parse and 1"], ("main", 1),
                 id="assembly"),
])
def test_only_code_that_can_run_counts(tmp_path: Path, lines: list[str], expected: tuple[str, int]) -> None:
    found, = search(tmp_path, *lines)
    assert used(found) == ([("setvbuf", expected[0], "a.cpp", expected[1])] if expected else []) and not found.missing
    assert (found.program_id, found.main_path, found.names) == ("a", "a.cpp", NAMES)


def test_a_variable_uses_what_its_first_contents_name(tmp_path: Path) -> None:
    table = "hooks top constant [1 x ptr] [ptr @setvbuf]\nplace call setvbuf\n"
    lines = ("main ir %p = load ptr, ptr @more ; ret i32 0", "more top external global ptr", "parse and 1")
    found, = search(tmp_path, *lines, b="more top global ptr @hooks\n" + table)
    assert used(found) == [("setvbuf", "hooks", "b.cpp", None)] and not found.missing
    found, = search(tmp_path / "other", "main and 1", *lines[1:], b="more top global ptr @hooks\n" + table)
    assert not found.uses, "nothing that runs names the variable"


def test_naming_a_variable_of_a_library_is_a_use(tmp_path: Path) -> None:
    found, = search(tmp_path, "main ir %p = load ptr, ptr @stdout ; ret i32 0", "stdout top external global ptr", "parse and 1")
    assert used(found) == [("stdout", "main", "a.cpp", 1)]


@pytest.mark.parametrize("name", ["llvm.global_ctors", "llvm.global_dtors"])
def test_what_runs_before_or_after_main_counts(tmp_path: Path, name: str) -> None:
    row = "[1 x { i32, ptr, ptr }] [{ i32, ptr, ptr } { i32 65535, ptr @first, ptr null }]"
    lines = ("main and 1", "first call setvbuf", f"{name} top appending global {row}", "parse and 1")
    assert used(search(tmp_path, *lines)[0]) == [("setvbuf", "first", "a.cpp", 2)]


@pytest.mark.parametrize(("lines", "more", "says"), [
    pytest.param(["main call dlopen", "parse and 1"], {}, "The program uses dlopen,", id="loads-code"),
    pytest.param(["main and 1", "parse and 1"], {"b": "error"}, "b.cpp did not compile.", id="not-compiled"),
    pytest.param(["main and 1", "parse and 1", "text assembly call setvbuf"], {},
                 "a.cpp has assembly outside its functions.", id="assembly"),
])
def test_what_cannot_be_read_is_missing(tmp_path: Path, lines: list[str], more: dict[str, str], says: str) -> None:
    [text] = search(tmp_path, *lines, **more)[0].missing
    assert text.startswith(says)


def test_a_program_without_known_callers_is_searched_and_open(tmp_path: Path) -> None:
    lines = ("main and 1", "parse call setvbuf")
    open_, = search(tmp_path, *lines, listed=programs("a", checked=False))
    assert used(open_) == [("setvbuf", "parse", "a.cpp", 2)]
    assert open_.missing == ("For this program, its callers were not checked.",)
    listed = [{**row, "function_ids": ["parse.other"] if row["program_id"] == "b" else None} for row in programs("a", "b")]
    listed[1]["function_ids"] = None
    first, second = search(tmp_path / "two", "main call serve", "serve call setvbuf", "parse and 1", listed=listed,
                           b="main call parse\n")
    assert used(first) == [("setvbuf", "serve", "a.cpp", 2)] and not second.uses, "each program has its own answer"


SETS = "%s = call ptr @signal(i32 2, ptr @stop) ; "


@pytest.mark.parametrize(("lines", "counts"), [
    pytest.param(["main call load"], False, id="no-handler"),
    pytest.param([f"main ir {SETS % '%o'}%r = call i32 @load(i32 1) ; ret i32 0", "stop and 1"], False, id="handler-elsewhere"),
    pytest.param([f"main ir {SETS % '%o'}%r = call i32 @load(i32 1) ; ret i32 0", "stop call load"], True, id="handler-reaches-it"),
    pytest.param([f"main ir {SETS % '%o'}ret i32 0", "stop call longjmp"], True, id="handler-jumps"),
    pytest.param([f"main ir {SETS % '%o'}%r = call i32 @load(i32 1) ; ret i32 0", f"stop ir {SETS % '%o'}ret i32 0"], False,
                 id="handler-sets-itself-again"),
    pytest.param([f"main ir {SETS % '%o'}%r = call i32 @load(i32 1) ; ret i32 0",
                  "stop ir %o = call ptr @signal(i32 2, ptr @last) ; ret i32 0", "last call load"], True,
                 id="handler-sets-another"),
    pytest.param(["main ir %o = call ptr @signal(i32 13, ptr inttoptr (i64 1 to ptr)) ; %p = call ptr @signal(i32 2, ptr null) ; "
                  "%r = call i32 @load(i32 1) ; ret i32 0"], False, id="ignored-and-default"),
    pytest.param(["main ir %o = call ptr @signal(i32 13, ptr inttoptr (i64 8 to ptr)) ; %r = call i32 @load(i32 1) ; ret i32 0"],
                 True, id="another-number"),
    pytest.param(["main ir %h = load ptr, ptr @more ; %o = call ptr @signal(i32 2, ptr %h) ; %r = call i32 @load(i32 1) ; ret i32 0",
                  "more top external global ptr"], True, id="handler-not-known"),
    pytest.param(["main ir %o = call ptr @signal(i32 2, ptr @far) ; %r = call i32 @load(i32 1) ; ret i32 0"], True,
                 id="handler-without-code"),
    pytest.param([f"main ir {SETS % '%o'}%p = ptrtoint ptr @signal to i64 ; %r = call i32 @load(i32 1) ; ret i32 0", "stop and 1"],
                 True, id="address-of-signal"),
    pytest.param(["main ir %h = load ptr, ptr @hooks ; %r = call i32 @load(i32 1) ; ret i32 0", "hooks top global ptr @signal",
                  "extra call signal"], True, id="signal-in-a-table"),
    pytest.param(["main call load sigaction"], True, id="sigaction"),
    pytest.param([f"main ir {SETS % '%o'}%r = call i32 @load(i32 1) ; ret i32 0", "stop call puts"], True, id="handler-calls-a-library"),
    pytest.param([f"main ir {SETS % '%o'}%r = call i32 @load(i32 1) ; ret i32 0",
                  "stop ir %h = load ptr, ptr @more ; %r = call i32 %h(i32 1) ; ret i32 0", "more top external global ptr"], True,
                 id="handler-calls-a-pointer"),
    pytest.param([f"main ir {SETS % '%o'}%r = call i32 @load(i32 1) ; ret i32 0",
                  'stop ir call void asm "\\09nop\\0A", ""() ; ret i32 0'], True, id="handler-with-assembly"),
    pytest.param(["main call load", "never_run ir %o = call ptr @signal(i32 2, ptr @load) ; ret i32 0"], False,
                 id="set-where-nothing-runs"),
])
def test_a_jump_counts_if_a_signal_handler_may_reach_it(tmp_path: Path, lines: list[str], counts: bool) -> None:
    found, = search(tmp_path, *lines, "load call longjmp", "parse and 1", names=("longjmp", "setvbuf"))
    assert found.uses and {(row.name, row.outside_handlers) for row in found.uses} == {("longjmp", not counts)}
    assert not found.missing


def test_only_jumps_are_judged_by_the_handlers(tmp_path: Path) -> None:
    found, = search(tmp_path, "main call load", "load call longjmp setvbuf", "parse and 1", names=("longjmp", "setvbuf"))
    assert {row.name: row.outside_handlers for row in found.uses} == {"longjmp": True, "setvbuf": False}


def libraries(*names: str, **homes: tuple[str, ...]) -> LibraryImports:
    """A C library, a library for TLS that needs a missing one and imports ``setvbuf``, and an archive."""
    return LibraryImports(frozenset(names or NAMES), ("libc",), homes, {
        "libc": LinkedFile("c" * 64, frozenset(), (), ()),
        "libtls": LinkedFile("d" * 64, frozenset({"setvbuf"}), ("libc", "libdeep"), ("libgone.so.1",), package=TLS),
        "libdeep": LinkedFile("e" * 64, frozenset({"stdout"}), (), ())})


def test_only_the_libraries_that_the_program_gets_count(tmp_path: Path) -> None:
    lines = ("main call puts", "parse and 1", "never_run call connect")
    quiet, = search(tmp_path, *lines, libraries=libraries(puts=("libc",), connect=("libtls",)))
    assert not quiet.uses and not quiet.missing
    found, = search(tmp_path / "tls", "main call connect", *lines[1:], libraries=libraries(connect=("libtls",)))
    assert found.uses == (NameUse("setvbuf", "libtls", None, None, "d" * 64, TLS),
                          NameUse("stdout", "libdeep", None, None, "e" * 64))
    assert found.missing == ("The build image does not have libgone.so.1, which libtls needs.",)


@pytest.mark.parametrize(("known", "says"), [
    pytest.param(libraries(puts=("libc",)), "No library of the build image has connect, so", id="no-home"),
    pytest.param(libraries("stdout", puts=("libc",), connect=("libc",)), "not searched for setvbuf.", id="other-names"),
    pytest.param("the container stopped", "The libraries of the program were not searched: the container stopped.", id="none"),
])
def test_a_library_that_is_not_known_is_missing(tmp_path: Path, known: LibraryImports | str, says: str) -> None:
    [text] = search(tmp_path, "main call puts connect", "parse and 1", libraries=known)[0].missing
    assert says in text


def test_without_names_nothing_is_searched(tmp_path: Path) -> None:
    assert search(tmp_path, "main and 1", "parse and 1", names=()) == ()


# The part that runs in the tool image.


SYMBOLS = {
    "/lib/start.o": "_start T 0 1\nmain U\n",
    "/lib/libc.so": "malloc@@V2 T 0 1\nstdout@@V2 D 0 1\ngets@V1 T 0 1\nwrite@V2 U\n",
    "/lib/libpart.a": "/lib/libpart.a[fork.o]:\nfork_hook T 0 1\nregister_fork U\n/lib/libpart.a[other.o]:\nother T 0 1\nstdout U\n",
    "/lib/libtls.so": "connect T 0 1\nstdout@V2 U\nsetvbuf@V2 w\n",
    "/lib/libdeep.so": "register_fork T 0 1\nsetvbuf U\n",
}
NEEDS = {"/lib/libtls.so": ("libdeep.so", "libgone.so")}


def image(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, always: Sequence[str], others: Sequence[str]) -> None:
    def read(tool: str, *words: str) -> str:
        path = words[-1]
        return SYMBOLS[path] if tool.endswith("nm") else "".join(
            f" 0x01 (NEEDED)  Shared library: [{name}]\n" for name in NEEDS.get(path, ()))

    monkeypatch.setattr(inside, "read", read)
    monkeypatch.setattr(inside, "compiler_for", lambda triple: ["clang++"])
    monkeypatch.setattr(inside, "machine", lambda path: (2, 62) if path.endswith(".so") else None)
    monkeypatch.setattr(inside, "linked", lambda compiler: list(always))
    monkeypatch.setattr(inside, "nameable", lambda compiler: list(others))
    monkeypatch.setattr(inside, "folders", lambda compiler: ["/lib"])
    monkeypatch.setattr(inside, "package", lambda path: plain(TLS) if path == "/lib/libtls.so" else None)
    monkeypatch.setattr(inside.os.path, "isfile", lambda path: path in SYMBOLS)
    monkeypatch.setattr(inside.os.path, "realpath", lambda path: path)
    monkeypatch.setattr(inside, "Path", lambda path: type("File", (), {"read_bytes": lambda self: path.encode()})())


def test_the_image_says_what_a_program_gets_with_each_symbol(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    image(monkeypatch, tmp_path, ("/lib/start.o", "/lib/libc.so", "/lib/libpart.a", "/lib/libm.ld"), ("/lib/libtls.so",))
    got = inside.imports({"triple": "x", "symbols": ["malloc", "fork_hook", "connect", "gets", "nowhere"],
                          "names": ["setvbuf", "stdout", "register_fork"], "defined": [], "sonames": []})
    assert got["always"] == ["/lib/start.o", "/lib/libc.so"]
    assert got["homes"] == {"malloc": ["/lib/libc.so"], "fork_hook": ["/lib/libpart.a(fork.o)"], "connect": ["/lib/libtls.so"]}
    files = {name: (row["imports"], row["needs"], row["missing"]) for name, row in got["files"].items()}
    assert files == {
        "/lib/start.o": ([], [], []), "/lib/libc.so": ([], [], []),
        "/lib/libpart.a(fork.o)": (["register_fork"], [], []),
        "/lib/libtls.so": (["setvbuf", "stdout"], ["/lib/libdeep.so"], ["libgone.so"]),
        "/lib/libdeep.so": (["setvbuf"], [], [])}
    assert len({row["sha256"] for row in got["files"].values()}) == 5
    assert {name: row["package"] for name, row in got["files"].items() if "package" in row} == {
        "/lib/libpart.a(fork.o)": None, "/lib/libtls.so": plain(TLS), "/lib/libdeep.so": None}, "for the files that use a name"


def test_a_library_of_every_program_comes_before_a_stand_in(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setitem(SYMBOLS, "/lib/libasan.so", "malloc T 0 1\nsetvbuf U\n")
    image(monkeypatch, tmp_path, ("/lib/libc.so",), ("/lib/libasan.so",))
    got = inside.imports({"triple": "x", "symbols": ["malloc"], "names": ["setvbuf"], "defined": [], "sonames": []})
    assert got["homes"] == {"malloc": ["/lib/libc.so"]} and list(got["files"]) == ["/lib/libc.so"]


# The job.


@pytest.mark.parametrize(("said", "found"), [
    (("(RUNPATH)  Library runpath: [{0}/other:{0}/deep]",), "deep"),
    (("(RPATH)  Library rpath: [{0}/deep]",), "deep"),
    (("(RPATH)  Library rpath: [{0}/deep]", "(RUNPATH)  Library runpath: [{0}/other]"), "system"),
    (("(RUNPATH)  Library runpath: [$ORIGIN/../deep]",), "deep"),
    (("(RUNPATH)  Library runpath: [${{ORIGIN}}/../deep]",), "deep"),
    (("(RUNPATH)  Library runpath: [{0}/deep:/usr/$LIB]",), "deep"),
    (("(RUNPATH)  Library runpath: [/usr/$LIB:{0}/deep]",), None),
    ((), "system"),
], ids=("runpath", "rpath", "runpath-replaces-rpath", "origin", "origin-in-braces", "found-before-unknown", "unknown-folder", "none"))
def test_a_library_can_name_the_folders_of_those_it_needs(
        monkeypatch: pytest.MonkeyPatch, tmp_path: Path, said: Sequence[str], found: str | None) -> None:
    for folder in ("own", "other", "deep", "system"):
        (tmp_path / folder).mkdir()
    for folder in ("deep", "system"):
        (tmp_path / folder / "libdeep.so").touch()
    rows = [" 0x01 (NEEDED)  Shared library: [libdeep.so]", *(f" 0x1d {row.format(tmp_path)}" for row in said)]
    monkeypatch.setattr(inside, "read", lambda *argv: "\n".join(rows))
    got = inside.needed(str(tmp_path / "own" / "libtop.so"), [str(tmp_path / "system")])
    assert got == {"libdeep.so": found and str((tmp_path / found / "libdeep.so").resolve())}


def limited(bench: Bench) -> dict[str, Any]:  # noqa: F811
    """The contract with a shared description of ``puts`` that holds while nothing uses ``setvbuf``."""
    library = LibraryDescriptions(
        "libc-2.39", "https://www.gnu.org/software/libc/manual", AuthorKind.MODEL, (), LibraryTerms("C library", "2.39", (), (), None),
        (LibraryFunction("puts", (LibrarySymbol("puts", "i32 (i32)"),), "It returns.", "returns", "chapter 12, puts",
                         limits=("own-buffers",)),),
        limits=(LibraryLimit("own-buffers", "No stream has a buffer of the program.", "chapter 12, setvbuf",
                             (UnusedName("setvbuf", ()),)),))
    folder = bench.folder / LIBRARIES_DIR
    folder.mkdir(parents=True)
    (folder / "libc-2.39.json").write_text(json.dumps(library.to_dict()), encoding="utf-8")
    return {**bench.contract({**FILES, "main.c": MAIN}), "programs": [
        {"program_id": "main", "main_path": "main.c", "callers_checked": True, "function_ids": None}],
        "libraries": [{"library_id": "libc-2.39", "sha256": library.identity_sha256, "sizes": []}]}


MAIN = "main call print\n"
MAKES = "low and 1\nnext call low\nprint call puts\nmake ir %p = call ptr @_Znwm(i64 8) ; ret i32 0\n"
SETS = "main ir %o = call ptr @_ZSt15set_new_handlerPFvvE(ptr null) ; ret i32 0\n"
NO_HANDLER = "limit:model/no-new-handler"


@pytest.mark.parametrize(("source", "native", "says"), [
    pytest.param(MAIN, FakeNative(), None, id="met"),
    pytest.param(MAIN + "set call setvbuf\nnear call set\n", FakeNative(), None, id="cannot-run"),
    pytest.param("main call set\nset call setvbuf\n", FakeNative(),
                 "in program main, setvbuf is used by set in main.c:2", id="used"),
    pytest.param(MAIN, FakeNative(imported=("setvbuf",)), "setvbuf is used by the library /usr/lib/libc.so.6", id="library"),
    pytest.param(MAIN, FakeNative(files=CaptureError("the container stopped")),
                 "The libraries of the program were not searched: they could not be read.", id="unread"),
])
def test_the_job_searches_the_programs_and_says_what_is_open(
    bench: Bench, source: str, native: FakeNative, says: str | None,  # noqa: F811
) -> None:
    got = bench.run({NAME: limited(bench)}, {**FILES, "main.c": source}, native=native)
    [row] = manifest_of(got).searches
    assert (row.program_id, row.names) == ("main", ("setvbuf",)) and bool(row.uses or row.missing) is bool(says)
    texts = [gap["reason"] for gap in got.result["gaps"] if "nothing can be refuted" in gap["reason"]]
    assert len(texts) == bool(says)
    if says:
        assert says in texts[0] and "needs limit:libc-2.39/own-buffers:" in texts[0]


def making(bench: Bench) -> dict[str, Any]:  # noqa: F811
    """A contract with a function that calls ``operator new``."""
    return {**bench.contract({"a.c": MAKES, "main.c": MAIN}, ("low", "make")), "programs": [
        {"program_id": "main", "main_path": "main.c", "callers_checked": True, "function_ids": None}]}


@pytest.mark.parametrize(("source", "native", "says"), [
    pytest.param(MAIN, FakeNative(), None, id="met"),
    pytest.param(SETS, FakeNative(), "_ZSt15set_new_handlerPFvvE is used by main in main.c:1", id="used"),
    pytest.param(MAIN, FakeNative(imported=("_ZSt15set_new_handlerPFvvE",)),
                 "_ZSt15set_new_handlerPFvvE is used by the library /usr/lib/libc.so.6", id="library"),
])
def test_what_the_rules_take_for_granted_is_searched_for_too(
    bench: Bench, source: str, native: FakeNative, says: str | None,  # noqa: F811
) -> None:
    got = bench.run({NAME: making(bench)}, {"a.c": MAKES, "main.c": source}, native=native)
    manifest = manifest_of(got)
    [limit] = [row for row in manifest.generated_assumptions if row.assumption_id == NO_HANDLER]
    assert [row.assumption_id for row in manifest.generated_assumptions if row.limits == (NO_HANDLER,)] == ["library:_Znwm"]
    assert [row.name for row in limit.not_used] == ["_ZSt15set_new_handlerPFvvE"] == list(manifest.searches[0].names)
    texts = [gap["reason"] for gap in got.result["gaps"] if "nothing can be refuted" in gap["reason"]]
    assert len(texts) == bool(says) and (not says or f"needs {NO_HANDLER}: in program main, {says}" in texts[0])


def test_a_description_of_the_contract_does_not_get_the_limits_of_the_rule_it_replaces(
    bench: Bench,  # noqa: F811
) -> None:
    files = {"a.c": MAKES, "main.c": MAIN}
    contract = making(bench)
    first = manifest_of(bench.run({NAME: contract}, files))
    [rule] = [plain(row) for row in first.generated_assumptions if row.assumption_id == "library:_Znwm"]
    own = {key: value for key, value in rule.items() if key != "limits"} | {"statement": "The program has its own handler."}
    second = manifest_of(bench.run({NAME: {**contract, "assumptions": [*contract["assumptions"], own]}}, files))
    assert NO_HANDLER not in {row.assumption_id for row in second.generated_assumptions} and not second.searches
