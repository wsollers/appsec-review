"""CBMC compares small C functions with their models."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

from appsec_review.container_runtime.catalog import load_catalog
from appsec_review.container_runtime.executor import ContainerExecutor
from appsec_review.lean.extract.bounded import BoundedCheck, BoundedChecker
from appsec_review.lean.extract.capture import CompileUnit, capture
from appsec_review.lean.extract.translate import Project, Translated

ROOT = Path(__file__).resolve().parents[3]
CODE = """
int byte_at(const unsigned char *p, unsigned n, unsigned i) {
  if (p == 0 || i >= n) return -1;
  return p[i];
}
void put_two(unsigned char *p, unsigned short v) {
  p[0] = (unsigned char)(v >> 8);
  p[1] = (unsigned char)v;
}
"""


def check(folder: Path, name: str, later: str = CODE) -> BoundedCheck:
    """``later`` is the text of the file when CBMC reads it."""
    docker = shutil.which("docker")
    if docker is None:
        pytest.skip("docker is not on this machine")
    for image in ("appsec-review/tool-cbmc", "appsec-review/tool-native-cpp"):
        if not subprocess.run([docker, "image", "ls", "-q", image], capture_output=True, check=False).stdout:
            pytest.skip(f"the image {image} is not on this machine")
    if not (ROOT / "deploy/dagster/host-pins.toml").is_file():
        pytest.skip("this checkout has no deploy/dagster/host-pins.toml, which pins the images")
    source = folder / "target"
    source.mkdir()
    (source / "f.c").write_text(CODE)
    executor = ContainerExecutor(load_catalog(ROOT), folder)
    captured = capture(executor, source, [CompileUnit("f.c", "/target", ("clang-18", "-std=c11", "-c", "/target/f.c"))], folder / "ir")
    project = Project()
    project.add_unit("f.c", captured.units["f.c"].text())
    model = project.translate("f.c", name)
    assert isinstance(model, Translated), model
    (source / "f.c").write_text(later)
    return BoundedChecker(executor, source, folder / "work", memory="512m").check(captured.units["f.c"], model, 4)


@pytest.mark.parametrize(("name", "same"), [
    ("byte_at", set()),
    # Of the shifted number only the low byte is used, which has no copy of the sign.
    ("put_two", {"a shift of a signed value fills with zeros", "zero extension copies the sign"}),
])  # fmt: skip
def test_the_model_of_a_function_agrees_and_wrong_models_do_not(tmp_path: Path, name: str, same: set[str]) -> None:
    found = check(tmp_path, name)
    assert found.evidence.passed, found
    assert not found.unreached and not found.stopped
    missed = {rule for rule, caught in found.controls if not caught}
    assert found.controls and missed == same


def test_a_model_of_other_code_does_not_agree(tmp_path: Path) -> None:
    found = check(tmp_path, "byte_at", CODE.replace("i >= n", "i > n"))
    assert found.evidence.equivalent is False
    assert found.differences
