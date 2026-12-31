"""Whether a program defines a name that the description of a library says no program defines."""
from __future__ import annotations

from collections.abc import Collection, Mapping, Sequence
from dataclasses import replace
import hashlib
import json
from pathlib import Path
import struct
from typing import Any

import pytest

from appsec_review.jobs.cpp_index_scopes import IndexScope
from appsec_review.jobs.job_lean_model_generation.built import built_programs, outputs_of
from appsec_review.lean.determination.describing import LIBRARIES_DIR
from appsec_review.lean.determination.libraries import (
    LibraryDescriptions, LibraryFunction, LibraryLimit, LibrarySymbol, LibraryTerms,
)
from appsec_review.lean.determination.searching import DefinitionSearch, NameUse, WantedNames
from appsec_review.lean.determination.vocabulary import AuthorKind
from appsec_review.lean.extract.harness import libraries as inside
from appsec_review.lean.extract.names_used import BuiltFile, LibraryImports, LinkedFile, NamesUsed
from tests.unit.job_lean_model_generation import fakes
from tests.unit.job_lean_model_generation.fakes import FakeNative
from tests.unit.job_lean_model_generation.test_job import FILES, NAME, Bench, bench, manifest_of  # noqa: F401
from tests.unit.job_lean_model_generation.test_names_used import SYMBOLS, contract_of, image
from tests.unit.job_lean_model_generation.test_uncaught import programs

NEW = "_Znwm"
MAIN = "main call parse"
SERVER = BuiltFile("build/server", "a" * 64, frozenset(), ("libc.so.6",))


def search(folder: Path, *lines: str, built: Sequence[BuiltFile] = (SERVER,), libraries: LibraryImports | str | None = None,
           names: Collection[str] = (NEW,), **more: str) -> DefinitionSearch:
    """What the program in ``a.cpp`` defines. Each line is one function or variable."""
    files = {"a.cpp": "\n".join(lines) + "\n", **{f"{name}.cpp": text for name, text in more.items()}}
    program, graph = fakes.compiled(folder, files)
    contract, code, keys = contract_of(program, graph, {"parse"}, programs("a"))
    wanted = WantedNames((), tuple(names))
    [row] = NamesUsed(code, libraries or fakes.one_library(program, wanted), {"a.cpp": tuple(built)}).searches(
        contract, wanted, keys)
    assert not (row.names or row.uses or row.missing) and row.definitions is not None
    return row.definitions


def places(found: DefinitionSearch) -> list[tuple[str, str | None, int | None]]:
    return [(row.user, row.source_path, row.line) for row in found.found]


@pytest.mark.parametrize(("lines", "expected"), [
    pytest.param((MAIN, f"parse call {NEW}"), [], id="only-calls-it"),
    pytest.param((MAIN, "parse and 1", f"{NEW} and 1"), [(NEW, "a.cpp", 3)], id="function-nobody-names"),
    pytest.param((MAIN, "parse and 1", f"local {NEW} and 1"), [], id="only-seen-in-its-file"),
    pytest.param((MAIN, "parse and 1", "own and 1", f"near alias own\n{NEW} alias own"), [("own", "a.cpp", 3)], id="alias"),
    pytest.param((MAIN, "parse and 1", f"{NEW} top global i32 0"), [(NEW, "a.cpp", None)], id="variable"),
    pytest.param((MAIN, "parse and 1", f"{NEW} top external global i32"), [], id="declared-variable"),
])
def test_a_definition_counts_and_a_call_does_not(
    tmp_path: Path, lines: Sequence[str], expected: list[tuple[str, str | None, int | None]],
) -> None:
    found = search(tmp_path, *lines)
    assert places(found) == expected and found.missing == ()


def test_another_file_can_define_it_but_not_that_of_another_program(tmp_path: Path) -> None:
    lines = (MAIN, "parse and 1")
    assert places(search(tmp_path / "one", *lines, pool=f"{NEW} and 1\n")) == [(NEW, "pool.cpp", 1)]
    assert places(search(tmp_path / "two", *lines, tool=f"main call {NEW}\n{NEW} and 1\n")) == []


@pytest.mark.parametrize(("more", "says"), [
    pytest.param({"pool": "error: no such header\n"}, "pool.cpp did not compile.", id="not-compiled"),
    pytest.param({"pool": "text assembly _Znwm: ret\n"}, "pool.cpp has assembly outside its functions.", id="assembly"),
])
def test_code_that_cannot_be_read_is_missing(tmp_path: Path, more: dict[str, str], says: str) -> None:
    found = search(tmp_path, MAIN, "parse and 1", **more)
    assert found.found == () and found.missing == (says,)


POOL = LibraryImports(frozenset(), (), {}, {
    "/lib/libpool.so": LinkedFile("d" * 64, frozenset(), ("/lib/libdeep.so",), ()),
    "/lib/libdeep.so": LinkedFile("e" * 64, frozenset(), (), ("libgone.so.1",), frozenset({NEW}))},
    frozenset({NEW}), {"libpool.so.1": "/lib/libpool.so", "libabsent.so.2": None})


@pytest.mark.parametrize(("built", "libraries", "user", "says"), [
    pytest.param((), None, None, "The build left no finished program with the main of a.cpp", id="not-built"),
    pytest.param((replace(SERVER, defines=frozenset({NEW})),), None, ("build/server", "a" * 64), None, id="linked-in"),
    pytest.param((replace(SERVER, missing=("build/server has no full symbol table.",)),), None, None,
                 "build/server has no full symbol table.", id="stripped"),
    pytest.param((replace(SERVER, needs=("libpool.so.1",)),), POOL, ("/lib/libdeep.so", "e" * 64),
                 "The build image does not have libgone.so.1, which /lib/libdeep.so needs.", id="library"),
    pytest.param((replace(SERVER, needs=("libabsent.so.2", "libnew.so.3")),), POOL, None,
                 "The build image does not have libabsent.so.2, libnew.so.3, which the finished program needs.", id="absent"),
    pytest.param((SERVER,), "the container stopped", None,
                 "The libraries of the program were not searched: the container stopped.", id="libraries-unread"),
    pytest.param((replace(SERVER, needs=()),), replace(POOL, defined=frozenset()), None,
                 "The libraries of the program were not searched for definitions of _Znwm.", id="other-names"),
])
def test_what_the_build_linked_counts_too(
    tmp_path: Path, built: Sequence[BuiltFile], libraries: LibraryImports | str | None, user: tuple[str, str] | None,
    says: str | None,
) -> None:
    found = search(tmp_path, MAIN, "parse and 1", built=built, libraries=libraries)
    assert found.found == ((NameUse(NEW, user[0], None, None, user[1]),) if user else ())
    assert len(found.missing) == bool(says) and all(says in text for text in found.missing)


def test_a_definition_in_the_code_is_not_named_again_for_the_finished_program(tmp_path: Path) -> None:
    built = (replace(SERVER, defines=frozenset({NEW, "_ZdlPv"})),)
    found = search(tmp_path, MAIN, "parse and 1", f"{NEW} and 1", names=("_ZdlPv", NEW), built=built)
    assert [(row.name, row.user) for row in found.found] == [("_ZdlPv", "build/server"), (NEW, NEW)]


# The part that runs in the image.


def test_only_an_additional_definition_in_the_image_counts(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """``libc.so`` is where the symbols come from anyway. ``libpool.so`` takes the place of one of them."""
    monkeypatch.setitem(SYMBOLS, "/lib/libpool.so", "malloc T 0 1\nstdout@V2 U\n")
    image(monkeypatch, tmp_path, ("/lib/libc.so",), ("/lib/libpool.so", "/lib/libtls.so"))
    asked = {"triple": "x", "symbols": ["malloc"], "names": [], "defined": ["malloc", "stdout", "connect", "register_fork"]}
    got = inside.imports({**asked, "sonames": ["libc.so", "libpool.so", "libtls.so", "libgone.so.1"]})
    assert got["sonames"] == {"libc.so": "/lib/libc.so", "libpool.so": "/lib/libpool.so", "libtls.so": "/lib/libtls.so",
                              "libgone.so.1": None}
    assert {name: row["defines"] for name, row in got["files"].items()} == {
        "/lib/libc.so": [], "/lib/libpool.so": ["malloc"], "/lib/libtls.so": [], "/lib/libdeep.so": ["register_fork"]}
    assert inside.imports({**asked, "sonames": []})["files"].keys() == {"/lib/libc.so"}


# The finished programs.


def elf(needed: Sequence[str] = (), defines: Sequence[str] = (), uses: Sequence[str] = (), soname: str = "",
        table: str = ".symtab") -> bytes:
    """A 64-bit file with the dynamic section and one symbol table, and nothing else."""
    def pool(names: Sequence[str]) -> tuple[bytes, dict[str, int]]:
        text, where = b"\0", {}
        for name in names:
            where[name] = len(text)
            text += name.encode() + b"\0"
        return text, where

    strings, at = pool([*needed, *([soname] if soname else []), *defines, *uses])
    titles, title = pool([table, ".strtab" if table == ".symtab" else ".dynstr", ".shstrtab"])
    symbols = bytes(24) + b"".join(struct.pack("<IBBHQQ", at[name], 0x12, 0, name in defines, 0, 0)
                                   for name in (*defines, *uses))
    start = 64 + 2 * 56
    tags = [*((1, at[name]) for name in needed), *([(14, at[soname])] if soname else []), (5, start), (10, len(strings)), (0, 0)]
    dynamic = b"".join(struct.pack("<QQ", *tag) for tag in tags)
    parts = [(strings, 3, 0), (dynamic, 6, 0), (symbols, 2 if table == ".symtab" else 11, 24), (titles, 3, 0)]
    offsets = [start + sum(len(part[0]) for part in parts[:number]) for number in range(len(parts) + 1)]
    names = [title[".strtab" if table == ".symtab" else ".dynstr"], 0, title[table], title[".shstrtab"]]
    sections = bytes(64) + b"".join(
        struct.pack("<IIQQQQIIQQ", names[number], kind, 0, 0, offsets[number], len(data), 1, 0, 1, size)
        for number, (data, kind, size) in enumerate(parts))
    segments = b"".join(struct.pack("<IIQQQQQQ", kind, 4, offset, offset, offset, size, size, 1) for kind, offset, size in (
        (1, 0, offsets[-1]), (2, offsets[1], len(dynamic))))
    header = b"\x7fELF\2\1\1" + bytes(9) + struct.pack(
        "<HHIQQQIHHHHHH", 3, 62, 1, 0, 64, offsets[-1], 0, 64, 56, 2, 64, len(parts) + 1, len(parts))
    return header + segments + b"".join(part[0] for part in parts) + sections


def finished(scope: IndexScope, files: Mapping[str, bytes], links: Mapping[str, Sequence[str]]) -> IndexScope:
    """The project after its build: the files it left, and the sources that were linked into each."""
    for name, data in files.items():
        (scope.case_root / name).write_bytes(data)
    return replace(
        scope,
        compile_commands=tuple({**row, "output_path": f"build/{row['target_path']}.o"} for row in scope.compile_commands),
        outputs=tuple({"path": name, "kind": "library" if ".so" in name else "executable",
                       "sha256": hashlib.sha256(data).hexdigest()} for name, data in files.items()),
        link_commands=tuple({"output_path": name, "input_paths": [f"build/{source}.o" for source in sources]}
                            for name, sources in links.items()))


def test_the_finished_programs_of_a_file_are_read_with_the_libraries_of_the_project(tmp_path: Path) -> None:
    scope = finished(fakes.project_in(tmp_path / "case", {"a.cpp": "", "b.cpp": "", "tool.cpp": ""}), {
        "build/server": elf(["libown.so.1", "libc.so.6"], ["main"], [NEW]), "build/bench": elf([], [NEW, "main"]),
        "build/libown.so": elf(["libplugin.so", "libz.so.1"], [f"{NEW}@@V1"], soname="libown.so.1"),
        "build/libplugin.so": elf(["libm.so.6"], table=".dynsym")},
        {"build/server": ["a.cpp", "b.cpp"], "build/bench": ["a.cpp"]})
    outputs = outputs_of(scope)
    assert {path: [row.name for row in rows] for path, rows in outputs.programs.items()} == {
        "a.cpp": ["build/bench", "build/server"], "b.cpp": ["build/server"]}
    found = built_programs(outputs, ["a.cpp", "tool.cpp"], [NEW])
    assert found.keys() == {"a.cpp"}
    assert [(row.file, sorted(row.defines), row.needs) for row in found["a.cpp"]] == [
        ("build/bench", [NEW], ()), ("build/server", [], ("libc.so.6",)), ("build/libown.so", [NEW], ("libz.so.1",)),
        ("build/libplugin.so", [], ("libm.so.6",))]
    assert [row.missing for row in found["a.cpp"]] == [(), (), (), (
        "build/libplugin.so has no full symbol table, so what was linked into it is not known.",)]


@pytest.mark.parametrize(("data", "says"), [
    pytest.param(elf([], ["main"]) + b"more", "build/server is not the file that the build left.", id="changed"),
    pytest.param(None, "build/server could not be read: ", id="gone"),
])
def test_a_finished_program_that_cannot_be_read_is_missing(tmp_path: Path, data: bytes | None, says: str) -> None:
    scope = finished(fakes.project_in(tmp_path / "case", {"a.cpp": ""}), {"build/server": elf([], ["main"])},
                     {"build/server": ["a.cpp"]})
    file = scope.case_root / "build/server"
    if data is None:
        file.unlink()
    else:
        file.write_bytes(data)
    [row] = built_programs(outputs_of(scope), ["a.cpp"], [NEW])["a.cpp"]
    assert row.defines == frozenset() and len(row.missing) == 1 and row.missing[0].startswith(says)


# The job.


def own_new(bench: Bench) -> dict[str, Any]:  # noqa: F811
    """The contract with a shared description of ``puts`` that holds while no program has its own ``operator new``."""
    library = LibraryDescriptions(
        "libc-2.39", "https://www.gnu.org/software/libc/manual", AuthorKind.MODEL, (), LibraryTerms("C library", "2.39", (), (), None),
        (LibraryFunction("puts", (LibrarySymbol("puts", "i32 (i32)"),), "It returns.", "returns", "chapter 12, puts",
                         limits=("own-new",)),),
        limits=(LibraryLimit("own-new", "No program has its own operator new.", "[new.delete.single]", (), (NEW,)),))
    folder = bench.folder / LIBRARIES_DIR
    folder.mkdir(parents=True)
    (folder / "libc-2.39.json").write_text(json.dumps(library.to_dict()), encoding="utf-8")
    return {**bench.contract({**FILES, "main.c": "main call print\n"}), "programs": [
        {"program_id": "main", "main_path": "main.c", "callers_checked": True, "function_ids": None}],
        "libraries": [{"library_id": "libc-2.39", "sha256": library.identity_sha256, "sizes": []}]}


@pytest.mark.parametrize(("source", "program", "says"), [
    pytest.param(f"main call print {NEW}\n", elf(["libc.so.6"], ["main"], [NEW]), None, id="calls-it"),
    pytest.param(f"main call print\n{NEW} and 1\n", elf(["libc.so.6"], ["main", NEW]),
                 "in program main, _Znwm is defined by _Znwm in main.c:2", id="defines-it"),
    pytest.param("main call print\n", elf(["libc.so.6"], ["main", NEW]),
                 "in program main, _Znwm is defined by the file build/server", id="linked-in"),
    pytest.param("main call print\n", None, "The build left no finished program with the main of main.c", id="not-linked"),
])
def test_the_job_says_which_program_has_its_own_definition(
    bench: Bench, source: str, program: bytes | None, says: str | None,  # noqa: F811
) -> None:
    files = {**FILES, "main.c": source}

    def scopes(run_root: Path) -> Any:
        scope = fakes.project_in(run_root / "data" / "case", files)
        built = {} if program is None else {"build/server": program}
        return None, [finished(scope, built, {name: list(files) for name in built})], {}

    got = bench.run({NAME: own_new(bench)}, files, native=FakeNative(), scopes=scopes)
    [row] = manifest_of(got).searches
    assert row.names == () and row.definitions is not None and row.definitions.names == (NEW,)
    texts = [gap["reason"] for gap in got.result["gaps"] if "nothing can be refuted" in gap["reason"]]
    assert len(texts) == bool(says)
    if says:
        assert says in texts[0] and "needs limit:libc-2.39/own-new:" in texts[0]
