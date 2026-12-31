"""What another C++ project of the target compiles in the modeled files, with a compiler that needs no container."""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import replace
import hashlib
from pathlib import Path
from typing import Any

import pytest

from appsec_review.container_runtime.executor import ImageUnavailableError
from appsec_review.jobs.job_lean_model_generation.other_code import Pairs, side
from appsec_review.jobs.job_lean_model_generation.other_projects import (
    Files,
    OtherProject,
    build_of,
    configured_build,
    first_error,
    may_compile,
    targets_of_tests,
)
from appsec_review.lean.determination.identity import OutsideSource
from appsec_review.lean.determination.inventory import CodeLines
from appsec_review.lean.determination.model import LinkedLibrary
from appsec_review.lean.determination.other_builds import OtherBuild
from appsec_review.lean.extract import library
from appsec_review.lean.extract.inventory import Origins
from tests.unit.job_lean_model_generation import fakes
from tests.unit.job_lean_model_generation.fakes import FakeNative, cmake
from tests.unit.job_lean_model_generation.harness import Outcome, scope_of
from tests.unit.job_lean_model_generation.test_generated import built
from tests.unit.job_lean_model_generation.test_job import NAME, Bench, manifest_of

CODE = {"srv/a.c": "low and 1\nnext call low\nprint call puts\n", "lib/b.c": "other and 7\n"}
EVERY = ("low", "next", "print", "other")
LEFT_OUT = {"build_unit_id": "unit-srv", "root": "srv", "build_system": "cmake", "via": "parent_compiled_sources",
            "evidence": ["CMakeLists.txt:3", "srv/a.c"]}
IMAGE = OutsideSource("packages:1", hashlib.sha256(b"packages").hexdigest())


def c_library(*symbols: str, content: bytes = b"libc") -> LinkedLibrary:
    return LinkedLibrary("lib/libc.so.6", hashlib.sha256(content).hexdigest(), None, tuple(sorted(symbols)))


LIBC = (c_library("puts"),)


@pytest.fixture
def jobs(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Bench:
    monkeypatch.setattr(library, "LOCK", tmp_path / "lean.lock")
    return Bench(tmp_path, monkeypatch)


def run(jobs: Bench, options: Sequence[str] = (), files: Mapping[str, str] = CODE, *, contract: Any = None,
        native: FakeNative | None = None, flags: Sequence[str] = (), row: Mapping[str, Any] = LEFT_OUT, **more: Any) -> Outcome:
    """Run the job on a target whose project ``srv`` is left out and compiles ``srv/a.c`` with ``options``."""
    native = native or FakeNative(files=LIBC, configured={"srv": cmake("srv", {"server": {"srv/a.c": options}})})
    return jobs.run({NAME: contract or jobs.contract(files, EVERY)}, scopes=more.pop("scopes", fakes.scopes(files, flags)),
                    native=native, topology={"subsumed_build_units": [row]}, **more)


def shown(outcome: Outcome) -> dict[str, tuple[str, str | None]]:
    """The result and the reason for each place."""
    rows: tuple[OtherBuild, ...] | None = manifest_of(outcome).other_builds
    assert rows is not None and all(row.project == "srv" for row in rows)
    return {row.qualified_name or row.source_path: (row.result.value, row.reason) for row in rows}


def project(outcome: Outcome) -> Mapping[str, Any]:
    (row,) = outcome.result["other_projects"][fakes.PROFILE]["projects"]
    return row


def test_the_same_code_in_a_left_out_project_is_recorded_and_no_gap(jobs: Bench) -> None:
    got = run(jobs)

    assert got.result["gaps"] == []
    assert shown(got) == {name: ("same", None) for name in ("low", "next", "print")}
    manifest = manifest_of(got)
    ids = {row.function_id.split(":")[0]: row.function_id for row in manifest.functions}
    assert {row.qualified_name: row.function_ids for row in manifest.other_builds or ()} == {
        name: (ids[name],) for name in ("low", "next", "print")}
    assert manifest.build.project == "."
    assert (project(got)["status"], project(got)["compiled"], project(got)["built_in_review"]) == ("compared", ["srv/a.c"], False)


def test_a_target_with_one_project_has_an_empty_list(jobs: Bench) -> None:
    got = jobs.run({NAME: jobs.contract(CODE, EVERY)}, CODE, native=FakeNative(files=LIBC))

    assert manifest_of(got).other_builds == ()
    assert got.result["other_projects"] == {fakes.PROFILE: {"image": None, "projects": []}}


def test_another_macro_changes_a_function_and_its_callers(jobs: Bench) -> None:
    got = run(jobs, ["-D1=3"])

    assert shown(got) == {"low": ("different", "it has other code there"),
                          "next": ("different", "it uses low, which has other code there"), "print": ("same", None)}
    (gap,) = got.result["gaps"]
    assert "project srv of the target also compiles its code" in gap["reason"] and "2 functions" in gap["reason"]
    assert gap["retryable"] is False


@pytest.mark.parametrize(("code", "result"), [("fast low and 3", "different"), ("fast low and 1", "same")])
def test_the_optimization_level_counts_only_if_it_changes_code(jobs: Bench, code: str, result: str) -> None:
    files = {**CODE, "srv/a.c": f"slow low and 1\n{code}\nnext call low\n"}
    got = run(jobs, ["-O2"], files, contract=jobs.contract(files, ("low", "next", "other")))

    found = shown(got)
    assert (found["low"][0], found["next"][0]) == (result, result)
    assert result == "same" or found["low"][1] == "it is changed by the optimization level of that build"


def test_a_described_function_must_be_the_same_for_its_callers(jobs: Bench) -> None:
    contract = fakes.describing(jobs.contract(CODE, ("next", "print")), "low")
    assert shown(run(jobs, contract=contract))["next"] == ("same", None)
    found = shown(run(jobs, ["-D1=3"], contract=contract))

    assert found["next"] == ("different", "it uses low, which is only described and has other code there")
    assert found["print"] == ("same", None)


def test_the_reason_names_the_change_below_a_described_function(jobs: Bench) -> None:
    files = {**CODE, "srv/a.c": "low and 1\nnext call low\ntop call next\n"}
    contract = fakes.describing(jobs.contract(files, ("top", "other")), "next")
    assert shown(run(jobs, ["-D1=3"], files, contract=contract))["top"] == (
        "different", "it uses next, which is only described and runs low, which has other code there")


def test_a_version_or_a_function_that_only_the_other_project_compiles(jobs: Bench) -> None:
    files = {**CODE, "srv/a.c": "low and 1\nonly extra and 5\n"}
    contract = jobs.contract({**CODE, "srv/a.c": "low and 1\n"}, ("low", "other"))
    got = run(jobs, ["-Dlow=high", "-Donly=slow"], files, flags=["-Donly=fast"], contract=contract)

    assert shown(got) == {"high": ("different", "only this project compiles this version of the function"),
                          "extra": ("different", "only this project compiles it")}
    by_name = {row.qualified_name: row for row in manifest_of(got).other_builds or ()}
    assert by_name["high"].function_ids[0].startswith("low:") and by_name["extra"].function_ids == ()
    assert (by_name["extra"].start_line, by_name["extra"].end_line) == (2, 2)


def test_a_line_of_a_header_counts_for_every_function_it_is_compiled_into(jobs: Bench) -> None:
    ours = {"srv/a.c": "low from srv/x.h 2\n", "lib/b.c": "other and 7\n"}
    files = {**ours, "srv/c.c": "extra from srv/x.h 3\nplain and 5\n", "srv/x.h": "\n\n\n"}
    native = FakeNative(files=LIBC, configured={"srv": cmake("srv", {"server": {
        "srv/a.c": (), "srv/c.c": ["-include", "srv/x.h"]}})})
    def load(run_root: Path) -> Any:
        scope = fakes.project_in(run_root / "data/case", files)
        commands = tuple(row for row in scope.compile_commands if row["target_path"] in ours)
        return None, [replace(scope, compile_commands=commands)], {}

    got = run(jobs, contract=jobs.contract(ours, ("low", "other")), native=native, scopes=load)

    assert shown(got) == {"low": ("same", None), "extra": ("different", "only this project compiles it")}
    rows = {row.qualified_name: row for row in manifest_of(got).other_builds or ()}
    assert (rows["extra"].source_path, rows["extra"].start_line) == ("srv/c.c", 1)
    assert {name: row.code_elsewhere for name, row in rows.items()} == {
        "low": (CodeLines("srv/x.h", 2, 2),), "extra": (CodeLines("srv/x.h", 3, 3),)}


@pytest.mark.parametrize(("compiled", "rows"), [
    (["lib/b.c"], {("low", "different", ("low",))}),
    (["srv/a.c", "lib/b.c"], {("low", "same", ("low",)), ("low", "different", ()), ("next", "same", ("next",))})],
    ids=["only the other version", "both versions"])
def test_a_version_of_our_own_build_that_is_not_modeled_blocks_its_place(
        jobs: Bench, compiled: list[str], rows: set[tuple[str, str, tuple[str, ...]]]) -> None:
    code = {"srv/a.c": "header low and 1\nnext call low\n", "lib/b.c": "header low and 7\nother call low\n"}

    def load(run_root: Path) -> Any:
        scope = fakes.project_in(run_root / "data/case", {**code, "inc/shared.h": "\n"})
        return None, [replace(scope, compile_commands=tuple(row for row in scope.compile_commands if row["target_path"] in code))], {}

    native = FakeNative(files=LIBC, configured={"srv": cmake("srv", {"server": {
        path: ["-include", "inc/shared.h"] for path in compiled}})})
    got = run(jobs, contract=jobs.contract(code, ("next",)), native=native, scopes=load)

    found = manifest_of(got).other_builds or ()
    assert {(row.qualified_name, row.result.value, tuple(item.split(":")[0] for item in row.function_ids)) for row in found} == rows
    assert {row.reason for row in found} - {None} == {"it is a version of the function that is not modeled"}


def test_a_file_that_does_not_compile_there_counts_as_a_whole(jobs: Bench) -> None:
    got = run(jobs, ["-Dlow=error"])

    result, reason = shown(got)["srv/a.c"]
    assert result == "not_compared" and (reason or "").startswith("srv/a.c cannot be compared: error")
    assert set(shown(got)) == {"srv/a.c"} and project(got)["not_compiled"].keys() == {"srv/a.c"}


def test_every_file_of_a_project_that_cannot_be_configured_counts(jobs: Bench) -> None:
    failed = {"exit_code": 1, "output": "-- Found X\nCMake Error at CMakeLists.txt:4 (find_package):\n  no package\n\nCall Stack:\n  x"}
    got = run(jobs, native=FakeNative(files=LIBC, configured={"srv": failed}))

    reason = "it can't be configured here: CMake Error at CMakeLists.txt:4 (find_package): no package"
    assert shown(got) == {"srv/a.c": ("not_compared", reason)}
    assert reason in got.messages and project(got)["reason"] == reason
    assert got.component(NAME)["status"] == "generated"


def test_a_missing_image_loses_no_model(jobs: Bench) -> None:
    class Missing(FakeNative):
        def in_image(self, tool_id: str) -> FakeNative:
            raise ImageUnavailableError(f"no image for {tool_id}")

    got = run(jobs, native=Missing(files=LIBC), settings='other_projects_tool_id = "tool-packages"')

    assert shown(got) == {"srv/a.c": ("not_compared", "no image for tool-packages")}
    assert got.component(NAME)["status"] == "generated"
    assert "(no image for tool-packages)" in got.messages


@pytest.mark.parametrize("planned", [True, False], ids=["planned", "not in the plan"])
def test_a_project_that_was_not_built_is_configured_if_its_folder_is_known(jobs: Bench, planned: bool) -> None:
    system = {"build_unit_id": "unit-srv", "root": "srv", "build_system": "cmake"}
    native = FakeNative(files=LIBC, configured={"srv": cmake("srv", {"server": {"srv/a.c": ()}})})
    got = jobs.run({NAME: jobs.contract(CODE, EVERY)}, scopes=fakes.scopes(CODE, unavailable={"unit-srv": "no compiler"}),
                   native=native, topology={"build_systems": [system] if planned else []})

    rows = manifest_of(got).other_builds or ()
    if planned:
        assert shown(got)["low"] == ("same", None)
    else:
        assert {(row.source_path, row.result.value) for row in rows} == {("srv/a.c", "not_compared"), ("lib/b.c", "not_compared")}
        assert all("no compiler" in (row.reason or "") for row in rows)


def test_a_second_accepted_project_is_compared_with_its_own_commands(jobs: Bench) -> None:
    def load(run_root: Path) -> Any:
        store, (main,), unavailable = fakes.scopes(CODE)(run_root)
        inner = fakes.project_in(run_root / "data" / "inner", {"a.c": CODE["srv/a.c"]}, ["-D1=3"])
        rows = tuple({**row, "target_path": f"srv/{row['target_path']}"} for row in inner.compile_commands)
        return store, [main, scope_of(inner.case_root, rows, "srv", "inner")], unavailable

    got = jobs.run({NAME: jobs.contract(CODE, EVERY)}, scopes=load, native=FakeNative(files=LIBC))
    assert shown(got)["low"] == ("different", "it has other code there")
    assert project(got)["built_in_review"] is True


@pytest.mark.parametrize(("listed", "count"), [(["check"], 0), ([], 3)], ids=["a test", "a program"])
def test_a_file_that_only_test_programs_compile_does_not_count(jobs: Bench, listed: list[str], count: int) -> None:
    files = {**CODE, "srv/a_test.c": "check and 1\n", "srv/main.c": "serve and 1\n"}
    programs = {"server": {"srv/main.c": ()}, "check": {"srv/a.c": ["-D1=3"], "srv/a_test.c": ()}}
    got = run(jobs, files=files, native=FakeNative(files=LIBC, configured={"srv": cmake("srv", programs, listed)}))

    assert len(shown(got)) == count and project(got)["test_programs"] == listed


@pytest.mark.parametrize(("build_file", "settings", "status"), [
    ("project(srv C)\n", ["-D1=3"], "compared"), ("add_library(srv a.c)\n", ["-D1=3"], "left_out")])
def test_a_folder_that_the_build_includes_counts_only_if_it_is_a_project(
        jobs: Bench, build_file: str, settings: list[str], status: str) -> None:
    files = {**CODE, "srv/CMakeLists.txt": build_file}

    def load(run_root: Path) -> Any:
        store, (scope,), unavailable = fakes.scopes(files)(run_root)
        commands = [row for row in scope.compile_commands if not row["target_path"].endswith(".txt")]
        return store, [replace(scope, compile_commands=tuple(commands))], unavailable

    got = run(jobs, settings, contract=jobs.contract(CODE, EVERY), scopes=load, row={**LEFT_OUT, "via": "add_subdirectory"})
    assert project(got)["status"] == status
    assert shown(got).get("low", ("absent",))[0] == ("different" if status == "compared" else "absent")


# The image with packages


def signed(jobs: Bench, code: str, main: Sequence[LinkedLibrary], other: Sequence[LinkedLibrary],
           options: Sequence[str] = ()) -> tuple[str, str | None]:
    """The result for ``sign`` if the review's image has the libraries ``main`` and the one with packages has ``other``."""
    files = {**CODE, "srv/a.c": code}
    packages = FakeNative(image=IMAGE, files=tuple(other), configured={"srv": cmake("srv", {"server": {"srv/a.c": options}})})
    got = run(jobs, files=files, contract=jobs.contract(files, ("sign", "other")),
              native=FakeNative(files=tuple(main), images={"tool-packages": packages}),
              settings='other_projects_tool_id = "tool-packages"')
    assert got.result["other_projects"][fakes.PROFILE]["image"] == {"name": IMAGE.name, "sha256": IMAGE.sha256}
    return shown(got)["sign"]


SSL = (c_library("SSL_write"),)
UPGRADED = (c_library("SSL_write", content=b"another version"),)
SAME, OTHER_FILE = ("same", None), ("different", "it calls SSL_write, which another library file has there")
UNKNOWN_FILE = ("not_compared", "it calls SSL_write, and it is not known which library file has it")


@pytest.mark.parametrize(("main", "other", "result"), [
    (SSL, SSL, SAME), (SSL, UPGRADED, OTHER_FILE), ((), SSL, UNKNOWN_FILE), ((), (), UNKNOWN_FILE)],
    ids=["same file", "other version", "only in packages", "in neither"])
def test_a_library_call_is_the_same_only_with_the_same_library_file(
        jobs: Bench, main: Sequence[LinkedLibrary], other: Sequence[LinkedLibrary], result: tuple[str, str | None]) -> None:
    assert signed(jobs, "sign call SSL_write\n", main, other) == result


@pytest.mark.parametrize(("main", "other", "roots", "result"), [
    (SSL, SSL, "5-", None), (SSL, SSL, "56", None), (SSL, UPGRADED, "55", OTHER_FILE), ((), (), "55", None),
    ((), SSL, "5-", UNKNOWN_FILE), ((), (), "56", UNKNOWN_FILE), ((), SSL, "55", UNKNOWN_FILE)],
    ids=["same file", "other root", "other file", "same root", "only there", "neither", "same root, only there"])
def test_a_system_root_stands_only_for_libraries_that_neither_project_knows(
        tmp_path: Path, main: Sequence[LinkedLibrary], other: Sequence[LinkedLibrary], roots: str,
        result: tuple[str, str] | None) -> None:
    _, graph = fakes.compiled(tmp_path, {**CODE, "srv/a.c": "sign call SSL_write\n"})
    ours, theirs = (side(graph, libraries, Origins(tmp_path, {"/": IMAGE, **(
        {} if root == "-" else {"/sysroot": OutsideSource("the sysroot folder", root * 64)})}))
        for libraries, root in zip((main, other), roots))
    sign, = ours.by_name["sign"]
    found = [problem for _, problem in Pairs(ours, theirs, frozenset()).problems([(sign, sign)]).values()]
    assert [("not_compared" if row.unknown else "different", f"it {row.text}") for row in found] == [result] * bool(result)


def test_a_package_in_place_of_the_targets_own_replacement_is_different(jobs: Bench) -> None:
    """The review compiles the replacement of ``SSL_write`` in the target. The project uses the package."""
    code = "sign call SSL_write\nonly SSL_write and 1\n"
    assert signed(jobs, code.replace("only", "slow"), SSL, SSL, ["-Dslow=fast"])[0] == "different"


# Reading the files and the build description


def files_in(folder: Path, texts: Mapping[str, str]) -> Files:
    for path, text in texts.items():
        (folder / path).parent.mkdir(parents=True, exist_ok=True)
        (folder / path).write_text(text)
    return Files({path: folder / path for path in texts})


def test_the_include_search_follows_the_last_part_of_a_path(tmp_path: Path) -> None:
    found = files_in(tmp_path, {
        "srv/a.c": '#include <deep/b.h>\n#  include "c.h" // other\n', "lib/x/b.h": '#include \\\n "d.h"\n', "old/b.h": "",
        "d.h": "", "e.h": "", "f.c": ""})
    headers = ["lib/x/b.h", "old/b.h", "d.h", "e.h", "f.c"]

    assert found.reached(["srv/a.c"], headers) == {"lib/x/b.h", "old/b.h", "d.h"}
    assert found.reached(["srv/a.c"], headers, any_header=True) == {"lib/x/b.h", "old/b.h", "d.h", "e.h"}


def test_an_include_of_a_macro_can_be_any_header(tmp_path: Path) -> None:
    found = files_in(tmp_path, {"srv/a.c": '#include "b.h"\n', "b.h": "#include CONFIG\n", "c.h": "", "d.c": ""})
    assert found.reached(["srv/a.c"], ["b.h", "c.h", "d.c"]) == {"b.h", "c.h"}


def test_a_file_that_only_the_build_writes_can_include_any_header(tmp_path: Path) -> None:
    found = files_in(tmp_path, {"srv/a.c": "", "b.h": "", "c.c": ""})
    assert found.reached(["build/made.c", "srv/a.c"], ["b.h", "c.c"]) == {"b.h"}


@pytest.mark.parametrize(("texts", "result"), [
    ({}, {"srv/own.h"}),
    ({"srv/main.c": '#include "../lib/shared.h"\n'}, {"srv/own.h", "lib/shared.h"}),
    ({"srv/CMakeLists.txt": "add_library(x ../lib/used.c)\n"}, {"srv/own.h", "lib/used.c"}),
    ({"srv/CMakeLists.txt": "file(GLOB files ../lib/*.c)\n"}, {"srv/own.h", "lib/used.c", "lib/shared.h"})],
    ids=["own folder", "include", "named", "pattern"])
def test_what_a_project_without_commands_may_compile(tmp_path: Path, texts: Mapping[str, str], result: set[str]) -> None:
    found = files_in(tmp_path, {"srv/own.h": "", "lib/shared.h": "", "lib/used.c": "", **texts})
    assert may_compile(OtherProject("srv", "unit"), found, ["srv/own.h", "lib/shared.h", "lib/used.c"]) == result


def test_only_programs_made_for_testing_are_left_out() -> None:
    programs = {"server": {"srv/main.c": ()}, "check": {"srv/check_test.c": ()}, "smoke": {"srv/smoke.c": ()}}
    found = cmake("srv", programs, ["check", "smoke"])
    library_of = lambda name, *users: {  # noqa: E731
        "id": name, "name": name, "type": "STATIC_LIBRARY", "installed": False, "artifacts": [f"lib{name}.a"],
        "sources": [f"{name}.c"], "dependencies": [], "users": users}
    libraries = [library_of("both", "server", "check"), library_of("mocks", "check"), library_of("unused")]
    for row in found["targets"]:
        row["dependencies"] = [item["id"] for item in libraries if row["name"] in item["users"]]

    assert targets_of_tests([*found["targets"], *libraries], found["tests"]) == {"check", "mocks"}
    installed = [{**row, "installed": True} for row in found["targets"]]
    assert targets_of_tests(installed, found["tests"]) == set()


@pytest.mark.parametrize(("main", "paths"), [
    ("int main(int argc) {}\n", ("srv/main.c",)), ("// main()\nSTART(serve)\n", ())], ids=["found", "from a macro"])
def test_a_program_without_a_visible_main_makes_them_unknown(tmp_path: Path, main: str, paths: tuple[str, ...]) -> None:
    texts = {"srv/main.c": main, "srv/check_test.c": "int main() {}\n"}
    found = files_in(tmp_path / "source", texts)
    _, (scope,), _ = fakes.scopes(texts)(tmp_path / "run")
    described = cmake("srv", {"server": {"srv/main.c": ["-DA=1"]}, "check": {"srv/check_test.c": ()}}, ["check"])
    described["commands"].append({**described["commands"][0], "file": "/scratch/build/made.c"})
    (tmp_path / "work").mkdir()
    build = configured_build(described, "srv", scope, tmp_path / "source", found, tmp_path / "work")

    assert (build.main_paths, build.tests, build.generated) == (paths, ("check",), ("/scratch/build/made.c",))
    assert build.project is not None and [(unit.path, "-DA=1" in unit.argv) for unit in build.project.units] == [("srv/main.c", True)]


@pytest.mark.parametrize(("wrote", "more", "paths"), [
    ({"main.c": "int main() {}\n"}, {}, ("srv/a.c", "srv/build/main.c")),
    ({"unity.c": '#include "/workspace/srv/serve.c"\n'}, {}, ("srv/a.c", "srv/serve.c")),
    ({"main.c": "int main() {}\n"}, {"lost": ["main.c"]}, ()),
    ({"a.c": "int main() { return 1; }\n"}, {"folder": "srv"}, ()),
], ids=["generated", "included by a generated file", "text not kept", "source replaced"])
def test_a_built_program_counts_if_its_main_is_in_a_generated_file(
        tmp_path: Path, wrote: dict[str, str], more: dict[str, Any], paths: tuple[str, ...]) -> None:
    texts = {"a.c": "int main() {}\n", "serve.c": "int main() {}\n"}
    scope = built(tmp_path / "case", wrote, files=texts, root="srv", compiles=tuple(wrote), **more)
    scope = replace(scope, compile_commands=tuple(row for row in scope.compile_commands if row["target_path"] == "srv/a.c"))
    files = Files({f"srv/{name}": tmp_path / "case/source" / name for name in texts})

    build = build_of(OtherProject("srv", "unit-srv", scope=scope), scope, tmp_path, FakeNative(), files, tmp_path / "work")
    assert build.main_paths == paths


def test_the_reason_is_the_first_error_of_cmake() -> None:
    output = ("-- The C compiler is ready\nCMake Error at A.cmake:4 (message):\n  Could NOT find Z\n  (missing: Z_DIR)\n"
              "Call Stack (most recent call first):\n  CMakeLists.txt:9\n\nCMake Error: second\n")
    assert first_error(output) == "CMake Error at A.cmake:4 (message): Could NOT find Z (missing: Z_DIR)"
