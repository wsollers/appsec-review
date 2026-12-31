"""A saved capture is read back exactly, or refused."""
from __future__ import annotations

from dataclasses import replace
import hashlib
import json
from pathlib import Path

import pytest

from appsec_review.lean.determination.identity import DocumentRef, OutsideSource
from appsec_review.lean.extract.capture import Capture, CapturedUnit
from appsec_review.lean.saved_capture import INDEX_NAME, SavedCapture, load_capture, save_capture
from tests.unit.lean_determination.examples import sha, tool

INVENTORY = DocumentRef("inventory-one", sha("inventory"))
CLANG, IMAGE = tool("clang", "18"), OutsideSource("build-image", sha("image"))


def made(run: Path) -> Capture:
    for name in ("source", "build", "work"):
        (run / name).mkdir(parents=True)
    (run / "source" / "a.cpp").write_text("int f() { return 0; }")
    (run / "source" / "latest.cpp").symlink_to("a.cpp")
    ir = run / "work" / "0000.ll"
    ir.write_text("define i32 @f() { ret i32 0 }\n")
    return Capture(
        run / "source", {"clang++": "/usr/bin/clang++-18"},
        {
            "src/b.cpp": CapturedUnit("src/b.cpp", ("clang++", "-c", "b.cpp"), "/target", None, None, "no such header"),
            "src/a.cpp": CapturedUnit("src/a.cpp", ("clang++", "-DNAME=", ""), "/build",
                                      hashlib.sha256(ir.read_bytes()).hexdigest(), ir, ""),
        },
        {str(run / "build"): "/build"},
        {"src/a.cpp": {"build/server": True, "build/tool": False}},
    )


def saved(run: Path) -> Path:
    save_capture(run / "out", made(run), INVENTORY, CLANG, IMAGE, run)
    return run / "out"


def test_capture_is_read_back_from_its_own_copy_of_the_compiled_form(tmp_path: Path) -> None:
    folder = saved(tmp_path)
    (tmp_path / "work" / "0000.ll").unlink()

    back = load_capture(folder, tmp_path, INVENTORY)

    unit = back.capture.units["src/a.cpp"]
    assert unit.ir_path is not None and unit.ir_path.read_text().startswith("define i32 @f()")
    assert unit.argv == ("clang++", "-DNAME=", "") and unit.cwd == "/build"
    assert back.capture.units["src/b.cpp"].error == "no such header"
    assert back.capture.source_root == tmp_path.resolve() / "source"
    assert back.capture.mounts == {str(tmp_path.resolve() / "build"): "/build"}
    assert back.capture.programs == {"src/a.cpp": {"build/server": True, "build/tool": False}}
    assert back == SavedCapture(back.capture, INVENTORY, CLANG, IMAGE)


def test_run_can_move_and_the_file_names_no_host_folder(tmp_path: Path) -> None:
    saved(tmp_path / "run")
    assert str(tmp_path) not in (tmp_path / "run" / "out" / INDEX_NAME).read_text()
    (tmp_path / "run").rename(tmp_path / "moved")

    back = load_capture(tmp_path / "moved" / "out", tmp_path / "moved")

    assert back.capture.source_root == (tmp_path / "moved" / "source").resolve()


def test_changed_compiled_form_is_refused(tmp_path: Path) -> None:
    folder = saved(tmp_path)
    (folder / "00000.ll").write_text("define i32 @f() { ret i32 1 }\n")
    with pytest.raises(ValueError, match="was changed"):
        load_capture(folder, tmp_path)


def test_changed_source_is_refused(tmp_path: Path) -> None:
    folder = saved(tmp_path)
    (tmp_path / "source" / "a.cpp").write_text("int f() { return 1; }")
    with pytest.raises(ValueError, match="source, which holds what the code was built from, was changed"):
        load_capture(folder, tmp_path)


def test_capture_of_another_inventory_is_refused(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="belongs to inventory"):
        load_capture(saved(tmp_path), tmp_path, replace(INVENTORY, sha256=sha("other")))


def test_compiled_form_that_changed_before_saving_is_refused(tmp_path: Path) -> None:
    capture = made(tmp_path)
    (tmp_path / "work" / "0000.ll").write_text("changed")
    with pytest.raises(ValueError, match="changed after it was captured"):
        save_capture(tmp_path / "out", capture, INVENTORY, CLANG, IMAGE, tmp_path)
    assert not (tmp_path / "out" / INDEX_NAME).exists()


def test_source_outside_the_run_is_refused(tmp_path: Path) -> None:
    capture = made(tmp_path / "elsewhere")
    with pytest.raises(ValueError, match="not inside the run folder"):
        save_capture(tmp_path / "run" / "out", capture, INVENTORY, CLANG, IMAGE, tmp_path / "run")


@pytest.mark.parametrize("name", ["../elsewhere", "link"])
def test_folder_outside_the_run_is_refused_when_read(tmp_path: Path, name: str) -> None:
    folder = saved(tmp_path / "run")
    (tmp_path / "elsewhere").mkdir()
    (tmp_path / "run" / "link").symlink_to(tmp_path / "elsewhere")
    index = folder / INDEX_NAME
    document = json.loads(index.read_text())
    index.write_text(json.dumps({**document, "folders": [{**document["folders"][0], "path": name}]}))
    with pytest.raises(ValueError):
        load_capture(folder, tmp_path / "run")
