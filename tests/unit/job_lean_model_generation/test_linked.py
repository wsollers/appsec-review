"""Which library file of the build image has the functions that the models take from outside."""
from __future__ import annotations

from dataclasses import replace
from pathlib import Path

import pytest

from appsec_review.jobs.job_lean_model_generation.project import library_files, open_project
from appsec_review.lean.determination.component import ComponentContract
from appsec_review.lean.determination.model import LinkedLibrary, Package
from appsec_review.lean.extract import library, linked
from appsec_review.lean.extract.capture import CaptureError
from appsec_review.lean.extract.harness import libraries as inside
from tests.unit.job_lean_model_generation import fakes
from tests.unit.job_lean_model_generation.fakes import FakeNative
from tests.unit.job_lean_model_generation.test_job import NAME, Bench, bench, manifest_of  # noqa: F401

LIBC = LinkedLibrary("/usr/lib/libc.so.6", "c" * 64, Package("libc6", "2.39", "pkg:deb/ubuntu/libc6@2.39"),
                     ("gets", "low", "puts"))
LIBM = LinkedLibrary("/usr/lib/libm.so.6", "d" * 64, None, ("cosl",))


def test_a_manifest_lists_only_what_its_models_take_from_the_image(bench: Bench) -> None:  # noqa: F811
    got = bench.run({NAME: bench.contract()}, native=FakeNative(files=(LIBC, LIBM)))
    assert manifest_of(got).linked_libraries == (replace(LIBC, symbols=("puts",)),)


def test_without_the_library_files_the_models_are_still_made(bench: Bench) -> None:  # noqa: F811
    got = bench.run({NAME: bench.contract()}, native=FakeNative(files=CaptureError("the container stopped")))
    assert manifest_of(got).linked_libraries == () and got.component(NAME)["status"] == "generated"
    gap, = (row for row in got.result["gaps"] if "library files" in row["reason"])
    assert "the container stopped" in gap["reason"] and not gap["retryable"]


def test_the_image_says_nothing_about_a_build_with_its_own_system_root(tmp_path: Path) -> None:
    files = {"a.c": "print call puts\n"}
    program, _ = fakes.compiled(tmp_path / "code", files)
    project = open_project(fakes.project_in(tmp_path / "case", files), tmp_path / "tool-io")
    native = FakeNative(files=(LIBC,))
    assert library_files(native, project, program, tmp_path) == (LIBC,)
    assert library_files(native, replace(project, mounts={tmp_path: "/sysroot"}), program, tmp_path) == ()


def test_only_functions_without_a_body_are_looked_up(tmp_path: Path) -> None:
    program, _ = fakes.compiled(tmp_path, {"a.c": "print call puts\nask call help\nstop ir call void @llvm.trap(); ret i32 0\n",
                                           "b.c": "help and 1\n"})
    assert linked.undefined_functions(program) == ("puts",)


@pytest.mark.parametrize(("standard", "archived", "others", "found"), [
    pytest.param({"libc": {"malloc"}}, set(), {"libasan": {"malloc"}}, {"libc": ["malloc"]}, id="stand-in"),
    pytest.param({"libc": {"puts"}}, set(), {"libz": {"malloc"}}, {"libz": ["malloc"]}, id="one-other"),
    pytest.param({"libc": {"puts"}}, set(), {"libssl": {"malloc"}, "libtls": {"malloc"}}, {}, id="several"),
    pytest.param({"libc": {"malloc"}, "libm": {"malloc"}}, set(), {"libz": {"malloc"}}, {}, id="several-standard"),
    pytest.param({"libc": {"puts"}}, {"malloc"}, {"libz": {"malloc"}}, {}, id="static"),
])
def test_the_libraries_of_every_program_come_first(
    standard: dict[str, set[str]], archived: set[str], others: dict[str, set[str]], found: dict[str, list[str]],
) -> None:
    assert inside.choose({"malloc"}, standard, archived, others) == found


def test_a_version_kept_for_old_programs_and_a_variable_are_no_functions(monkeypatch: pytest.MonkeyPatch) -> None:
    listing = "puts@@GLIBC_2.2.5 T 10 5\ngets@GLIBC_2.2.5 T 20 5\nplain W 30\nmemcpy@@GLIBC_2.14 i 40\nstdout@@GLIBC_2.2.5 D 50\n"
    monkeypatch.setattr(inside, "run", lambda *argv: listing)
    assert inside.functions("libc.so.6", "-D") == {"puts", "plain", "memcpy"}
