"""Files that a container left are read only if they are plain files."""

from __future__ import annotations

import json
import os
from hashlib import sha256
from pathlib import Path
from types import SimpleNamespace

import pytest

from appsec_review.lean.compare import run as R
from appsec_review.lean.determination.counterexample import native_files
from appsec_review.lean.extract import capture as K
from appsec_review.lean.left_files import UnusableFile, left_file_sha256, read_left_file

ODD = ("directory", "link", "missing", "pipe")


def _leave(path: Path, case: str) -> None:
    """Put something other than a plain file at ``path``. The link leads to a file that looks right."""
    real = path.with_name("elsewhere")
    if path.exists():
        path.rename(real)
    {"directory": path.mkdir, "link": lambda: path.symlink_to(real), "missing": lambda: None,
     "pipe": lambda: os.mkfifo(path)}[case]()


@pytest.mark.parametrize("read", [read_left_file, left_file_sha256])
@pytest.mark.parametrize("case", [*ODD, "too large"])
def test_only_a_plain_file_within_the_limit_is_read(case: str, read, tmp_path: Path) -> None:
    file = tmp_path / "left"
    file.write_bytes(b"12345")
    assert read(file, 5) == (b"12345" if read is read_left_file else sha256(b"12345").hexdigest())
    if case == "too large":
        file.write_bytes(b"123456")
    else:
        _leave(file, case)
    with pytest.raises(UnusableFile, match="left"):
        read(file, 5)


class _Native:
    """A comparer whose native run leaves good files, except for one."""

    def __init__(self, folder: Path, monkeypatch: pytest.MonkeyPatch, memory_error: dict | None = None) -> None:
        self.folder, self.odd, self.memory_error = folder, ("", ""), memory_error
        unit = SimpleNamespace(argv=("clang",), cwd="/target", ir_path=folder / "0000.ll")
        self.comparer = R.Comparer(
            SimpleNamespace(project=SimpleNamespace(units={"a.cpp": SimpleNamespace(module=None, layout=None)}, statics=None),
                            closure=lambda key: ()),  # type: ignore[arg-type]
            SimpleNamespace(units={"a.cpp": unit}, source_root=folder, mounts={}),  # type: ignore[arg-type]
            None, None, folder)  # type: ignore[arg-type]
        monkeypatch.setattr(self.comparer, "linked_units", lambda unit, plans: [])
        monkeypatch.setattr(R, "native_request", self.request)

    def request(self, *_: object) -> dict:
        for name in ("address", "memory"):
            (self.folder / name).write_bytes(name.encode())
            (self.folder / f"{name}.out").write_text("symbols addresses\n0.0 ok\n")
        name, case = self.odd
        if name:
            _leave(self.folder / name, case)
        return {"memory_error": self.memory_error, "blocks": [], "paths": [], "again": [], "tables": {}, "taken": {}, "inlined": []}

    def run(self, **options: bool) -> dict[str, R.Run]:
        return self.comparer.native("a.cpp", [], self.folder, (), **options)[0]


def test_plain_native_files_are_used(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    runs = _Native(tmp_path, monkeypatch).run()
    assert runs["0.0"].status == "ok" and runs["0.0"].memory is not None
    assert R.binary_digests(tmp_path) == {n: sha256(n.encode()).hexdigest() for n in ("address", "memory")}
    assert [f.name for f in native_files(tmp_path)] == ["address", "address.out", "memory", "memory.out"]


def test_only_a_comparison_changes_results_that_cpp_leaves_open(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    native = _Native(tmp_path, monkeypatch)
    for options, value in (({}, "false"), ({"signs": True}, "true")):
        native.run(**options)
        assert f"const bool lx_signs = {value};" in (tmp_path / R.CALLS).read_text()


@pytest.mark.parametrize("name", ["address", "address.out", "memory", "memory.out"])
@pytest.mark.parametrize("case", ODD)
def test_a_native_run_that_left_anything_else_has_no_result(name: str, case: str, tmp_path: Path,
                                                            monkeypatch: pytest.MonkeyPatch) -> None:
    native = _Native(tmp_path, monkeypatch)
    native.odd = name, case
    with pytest.raises(RuntimeError, match=name.removesuffix(".out")):
        native.run()


def test_a_failed_memory_build_needs_no_files_but_may_not_leave_a_link(tmp_path: Path,
                                                                       monkeypatch: pytest.MonkeyPatch) -> None:
    native = _Native(tmp_path, monkeypatch, {"error": "native build failed", "detail": ""})
    native.odd = "memory", "missing"
    memory = native.run()["0.0"].memory
    assert memory is not None and memory.status == "harness"
    assert list(R.binary_digests(tmp_path)) == ["address"]
    (tmp_path / "memory").symlink_to(tmp_path / "elsewhere")
    with pytest.raises(UnusableFile, match="memory"):
        R.binary_digests(tmp_path)
    assert tmp_path / "memory" not in native_files(tmp_path)


@pytest.mark.parametrize("case", ["directory", "link", "pipe"])
def test_the_answer_of_the_native_tool_must_be_a_plain_file(case: str, tmp_path: Path) -> None:
    def execute(_: object) -> SimpleNamespace:
        (tmp_path / "result.json").write_text(json.dumps({"units": []}))
        if case != "plain":
            _leave(tmp_path / "result.json", case)
        return SimpleNamespace(terminal_status="COMPLETED", exit_code=0)

    executor = SimpleNamespace(execute=execute)
    with pytest.raises(UnusableFile, match="result.json is not a regular file"):
        K.native_request(executor, tmp_path, tmp_path, {})  # type: ignore[arg-type]
    (tmp_path / "result.json").rmdir() if case == "directory" else (tmp_path / "result.json").unlink()
    case = "plain"
    assert K.native_request(executor, tmp_path, tmp_path, {}) == {"units": []}  # type: ignore[arg-type]
