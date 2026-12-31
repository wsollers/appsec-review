"""The libraries of a project come from the image that it was built in."""
from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from functools import partial
import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from appsec_review.jobs.job_lean_model_generation import project as jobs
from appsec_review.jobs.job_lean_model_generation.project import (
    ContainerTools,
    library_record,
    linked_from,
    open_project,
)
from appsec_review.lean.determination.model import LinkedLibrary, Package
from appsec_review.lean.determination.searching import WantedNames
from appsec_review.lean.extract.build_image import BuildImageError, build_image_request
from appsec_review.lean.extract.harness import libraries as inside
from appsec_review.lean.extract.names_used import LibraryImports, NamesUsed
from tests.unit.job_lean_model_generation import fakes
from tests.unit.job_lean_model_generation.test_names_used import NAMES, contract_of

BUILT_IN, OTHER = f"sha256:{'b' * 64}", f"sha256:{'e' * 64}"
LIBC, LIBZ = "/usr/lib/libc.so.6", "/usr/lib/libz.so.1"
WANTED = WantedNames(NAMES)
FILES = {"a.cpp": "main call puts\nparse and 1\n"}


def imports(*files: tuple[str, Mapping[str, Any]], homes: Mapping[str, list[str]] | None = None) -> dict[str, Any]:
    """What the image answers to a search. Each file imports none of the names and needs nothing else."""
    return {"always": [LIBC], "homes": {"puts": [LIBC]} if homes is None else homes, "sonames": {},
            "files": {path: {"sha256": "c" * 64, "imports": [], "needs": [], "missing": [], "defines": [], **row}
                      for path, row in files}}


@dataclass
class Docker:
    """The Docker client. ``images`` are the images by ID and by tag, and ``answer`` is what a run leaves behind."""

    answer: object = None
    images: dict[str, str] = field(default_factory=lambda: {BUILT_IN: BUILT_IN, "project-build:local": BUILT_IN})
    exit_code: int = 0
    timed_out: bool = False
    ran: list[Sequence[str]] = field(default_factory=list)
    asked: list[dict[str, Any]] = field(default_factory=list)

    def __call__(self, argv: Sequence[str], timeout: int) -> tuple[int, bytes, bytes, bool]:
        if argv[1:3] == ("image", "inspect"):
            found = self.images.get(argv[3])
            return (0, f"{found}\n".encode(), b"", False) if found else (1, b"", b"No such image", False)
        if argv[1] == "run":
            self.ran.append(argv)
            mount = next(word for word in argv if word.endswith("dst=/workspace"))
            folder = Path(mount.split("src=")[1].split(",")[0])
            self.asked.append(json.loads((folder / "request.json").read_text("utf-8")))
            if self.answer is not None:
                (folder / "result.json").write_text(json.dumps(self.answer), "utf-8")
            return self.exit_code, b"", b"Traceback\nValueError: no compiler\n" * bool(self.exit_code), self.timed_out
        return 0, b"", b"", False


@pytest.fixture
def tools(monkeypatch: pytest.MonkeyPatch) -> Callable[[Docker], ContainerTools]:
    def make(docker: Docker) -> ContainerTools:
        signed = SimpleNamespace(verify=lambda ref, *, reference=None: SimpleNamespace(verified=True))
        monkeypatch.setattr(jobs, "build_image_request", partial(build_image_request, runner=docker, image_verifier=signed))
        monkeypatch.setattr(jobs, "native_request", lambda *_: pytest.fail("the tool image was asked"))
        made = object.__new__(ContainerTools)
        made.executor, made.image = SimpleNamespace(), fakes.IMAGE  # type: ignore[assignment]
        return made
    return make


def opened(folder: Path, image: Mapping[str, Any] | None = None, *, sysroot: bool = True) -> tuple[Any, Any, Any]:
    program, graph = fakes.compiled(folder / "code", FILES)
    scope = fakes.project_in(folder / "case", FILES)
    if sysroot:
        (scope.case_root / "sysroot").mkdir()
    receipt = {"image": {"image_tag": "project-build:local", "image_id": BUILT_IN, "family": "native",
                         "user": "10001:10001"} if image is None else image}
    return open_project(replace(scope, build_receipt=receipt), folder / "tool-io"), program, graph


def searched(program: Any, graph: Any, found: LibraryImports | str) -> tuple[str, ...]:
    """What the search of the program could not find out."""
    contract, code, keys = contract_of(program, graph, {"parse"})
    row, = NamesUsed(code, found).searches(contract, WANTED, keys)
    assert not row.uses
    return row.missing


@pytest.mark.parametrize("sysroot", [True, False])
@pytest.mark.parametrize("tag", [BUILT_IN, OTHER, None])
def test_the_libraries_are_read_in_the_image_that_the_receipt_names(
    tmp_path: Path, tools: Callable[[Docker], ContainerTools], sysroot: bool, tag: str | None,
) -> None:
    """The tag may name another image by now, or none."""
    project, program, graph = opened(tmp_path, sysroot=sysroot)
    row = {"file": LIBC, "sha256": "c" * 64, "symbols": ["puts"],
           "package": {"name": "libc6", "version": "2.39", "purl": "pkg:deb/ubuntu/libc6@2.39"}}
    known = {BUILT_IN: BUILT_IN} | ({"project-build:local": tag} if tag else {})
    docker = Docker({"libraries": [row]}, known)
    package = Package("libc6", "2.39", "pkg:deb/ubuntu/libc6@2.39")
    libraries = tools(docker).libraries(project, program, tmp_path / "libraries")
    assert libraries == (LinkedLibrary(LIBC, "c" * 64, package, ("puts",)),)
    docker.answer = imports((LIBC, {}))
    found = tools(docker).imports(project, program, WANTED, tmp_path / "imports")
    assert searched(program, graph, found) == ()
    assert [row["operation"] for row in docker.asked] == ["libraries", "imports"]
    for command in docker.ran:
        assert BUILT_IN in command and command[command.index("--network") + 1] == "none" and "--read-only" in command
    record = library_record(project, fakes.IMAGE, libraries, found)
    assert record["image"] == {"tag": "project-build:local", "image_id": BUILT_IN, "role": "build image"}
    assert record["searched_files"] == {LIBC: {"sha256": "c" * 64, "missing": [], "defines": []}}


@pytest.mark.parametrize(("answer", "says"), [
    pytest.param(imports((LIBC, {}), homes={}), "No library of the build image has puts", id="none-has-the-function"),
    pytest.param(imports((LIBC, {"needs": [LIBZ]}), (LIBZ, {"missing": ["libother.so.2"]})),
                 f"The build image does not have libother.so.2, which {LIBZ} needs.", id="needed-by-another"),
])
def test_a_library_that_the_image_does_not_have_leaves_the_search_open(
    tmp_path: Path, tools: Callable[[Docker], ContainerTools], answer: dict[str, Any], says: str,
) -> None:
    project, program, graph = opened(tmp_path)
    missing, = searched(program, graph, tools(Docker(answer)).imports(project, program, WANTED, tmp_path / "imports"))
    assert says in missing


@pytest.mark.parametrize(("docker", "image", "says"), [
    pytest.param(Docker(images={}), None, "can't be used: build image is unavailable", id="gone"),
    pytest.param(Docker(images={"project-build:local": OTHER}), None, "can't be used: build image is unavailable",
                 id="only-the-tag-is-left"),
    pytest.param(Docker(exit_code=1), None, "doesn't tell its libraries: ValueError: no compiler", id="fails"),
    pytest.param(Docker(timed_out=True), None, "doesn't tell its libraries: no answer after 300 seconds", id="too-slow"),
    pytest.param(Docker(), None, "doesn't tell its libraries: exit code 0", id="no-answer"),
    pytest.param(Docker(), {}, "its receipt doesn't name the image", id="not-recorded"),
])
def test_without_the_image_nothing_is_known_about_the_libraries(
    tmp_path: Path, tools: Callable[[Docker], ContainerTools], docker: Docker, image: dict[str, Any] | None, says: str,
) -> None:
    """The tool image never answers for it."""
    project, program, graph = opened(tmp_path, image)
    with pytest.raises(BuildImageError, match=says):
        tools(docker).libraries(project, program, tmp_path / "libraries")
    found = tools(docker).imports(project, program, WANTED, tmp_path / "imports")
    missing, = searched(program, graph, found)
    assert missing.startswith("The libraries of the program were not searched: ") and says in missing
    assert says in library_record(project, fakes.IMAGE, (), found)["not_searched"]
    known = linked_from(project, fakes.IMAGE)
    assert known is None if image == {} else known is not None and f"sha256:{known.sha256}" == BUILT_IN


def test_an_old_answer_does_not_count(tmp_path: Path, tools: Callable[[Docker], ContainerTools]) -> None:
    project, program, _ = opened(tmp_path)
    work = tmp_path / "imports"
    assert isinstance(tools(Docker(imports((LIBC, {})))).imports(project, program, WANTED, work), LibraryImports)
    assert isinstance(tools(Docker()).imports(project, program, WANTED, work), str)


def test_a_project_built_without_its_own_image_uses_the_tool_image(
    tmp_path: Path, tools: Callable[[Docker], ContainerTools], monkeypatch: pytest.MonkeyPatch,
) -> None:
    project, program, _ = opened(tmp_path, {}, sysroot=False)
    made = tools(Docker())
    monkeypatch.setattr(jobs, "native_request", lambda executor, root, work, request: imports((LIBC, {})))
    found = made.imports(project, program, WANTED, tmp_path / "imports")
    assert isinstance(found, LibraryImports)
    assert library_record(project, fakes.IMAGE, (), found)["image"]["role"] == "tool image"
    assert linked_from(project, fakes.IMAGE) == fakes.IMAGE


@pytest.mark.parametrize(("installed", "machine", "command"), [
    pytest.param({"clang++-18", "g++"}, "aarch64-linux-gnu", ["/bin/clang++-18", "--target=x86_64-pc-linux-gnu"], id="clang"),
    pytest.param({"g++", "c++"}, "x86_64-linux-gnu", ["/bin/g++"], id="gcc"),
    pytest.param({"g++"}, "aarch64-linux-gnu", None, id="other-machine"),
    pytest.param(set(), "", None, id="none"),
])
def test_the_compiler_of_the_image_links_for_the_machine_of_the_code(
    monkeypatch: pytest.MonkeyPatch, installed: set[str], machine: str, command: list[str] | None,
) -> None:
    monkeypatch.setattr(inside.shutil, "which", lambda name: f"/bin/{name}" if name in installed else None)
    monkeypatch.setattr(inside, "run", lambda *argv: f"{machine}\n")
    if command is None:
        with pytest.raises(ValueError, match="no compiler of the image"):
            inside.compiler_for("x86_64-pc-linux-gnu")
    else:
        assert inside.compiler_for("x86_64-pc-linux-gnu") == command
