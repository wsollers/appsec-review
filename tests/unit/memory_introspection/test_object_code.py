"""Machine code is read without outside tools, and a file that cannot be read costs only itself."""

from __future__ import annotations

from pathlib import Path

from appsec_review.memory_introspection.object_code import ObjectFile, load_objects, source_roots

from .support import FIXTURES, line_of, objects

CALLS = FIXTURES / "compiled" / "calls.o"


def test_calls_are_placed_on_their_source_line() -> None:
    found = {(site.symbol, site.line) for site in objects().sites if site.path == "calls.cpp"}
    assert ("malloc", line_of("calls.cpp", "void *checked_alloc(")) in found
    assert ("strcmp", line_of("calls.cpp", "int str_same(")) in found


def test_unreadable_files_are_named_with_the_reason(tmp_path: Path) -> None:
    contents = {"bitcode": b"BC\xc0\xde" + b"\0" * 80, "text": b"not an object file", "cut_short": CALLS.read_bytes()[:900]}
    files = [ObjectFile(CALLS, "object/calls", "calls.cpp")]
    for name, data in contents.items():
        (tmp_path / name).write_bytes(data)
        files.append(ObjectFile(tmp_path / name, f"object/{name}", f"{name}.cpp"))
    code = load_objects(files, 2, {"gone.cpp": "the build kept no object file for it"})
    assert [item.source for item in code.read] == ["calls.cpp"] and code.calls
    unread = dict(code.unread)
    assert sorted(unread) == ["bitcode.cpp", "cut_short.cpp", "gone.cpp", "text.cpp"]
    assert "bitcode" in unread["bitcode.cpp"].lower()


def test_the_build_folder_is_worked_out_from_known_files() -> None:
    code = load_objects([ObjectFile(CALLS, "object/calls", "calls.cpp")], 1)
    roots = source_roots(code)
    assert len(roots) == 1 and roots[0].endswith("/")
    assert any(call.path == f"{roots[0]}calls.cpp" for call in code.calls)
