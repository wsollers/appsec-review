"""The offline comparison of target classes before and after today's rules, on a fixture run."""
from __future__ import annotations

import hashlib
import json

import pytest

from appsec_review.reporting import target_classes
from appsec_review.reporting.target_classes import Row, lines, main
from tests.unit.job_owasp_control_assessment.support import accepted_fixture
from tests.unit.job_security_tagging.test_collation import CLI_MAIN, HTTP_LOGIN


def _state(root):
    return {str(path.relative_to(root)): (path.stat().st_mtime_ns, hashlib.sha256(path.read_bytes()).hexdigest())
            for path in sorted(root.rglob("*")) if path.is_file()}


FILES = {
    "native/src/main.c": ("C", CLI_MAIN),
    "door/CMakeLists.txt": ("CMake", "add_executable(door main.c)\n"),
    "door/main.c": ("C", CLI_MAIN + "#include <netinet/in.h>\nint open_port(int s, struct sockaddr_in *a) {\n"
                                    "  return bind(s, (struct sockaddr *)a, sizeof *a);\n}\n"),
    "ask/CMakeLists.txt": ("CMake", "add_library(ask ask.c)\n"),
    "ask/ask.c": ("C", "#include <netinet/in.h>\nint ask(int s, struct sockaddr_in *a) {\n"
                       "  return connect(s, (struct sockaddr *)a, sizeof *a);\n}\n"),
}
COMPONENTS = {"component:0003": ("door", "door/CMakeLists.txt"), "component:0004": ("ask", "ask/CMakeLists.txt"),
              "component:0005": ("empty", "empty/CMakeLists.txt")}


def test_the_comparison_names_every_component_and_leaves_the_run_alone(tmp_path, capsys) -> None:
    fixture = accepted_fixture(tmp_path, source=HTTP_LOGIN, extra_files=FILES, extra_components=COMPONENTS)
    state = _state(fixture.run_root)
    assert main(["--run", str(fixture.run_root), "--json"]) == 0
    rows = {item["component"]: item for item in json.loads(capsys.readouterr().out)}
    assert _state(fixture.run_root) == state
    assert {cid: (row["before"], row["after"]) for cid, row in rows.items()} == {
        "component:0001": (["target:web-api"], ["target:web-api"]), "component:0002": (["target:cli"], ["target:cli"]),
        "component:0003": ([], ["target:cli", "target:network-service"]),
        "component:0004": ([], []), "component:0005": ([], [])}
    assert {cid for cid, row in rows.items() if row["controls_before"] != row["controls_after"]} == {"component:0003"}
    assert rows["component:0003"]["controls_after"] > rows["component:0003"]["controls_before"]
    assert rows["component:0003"]["why"] == ["door/main.c:11 opens a listening or bound socket"]
    assert "network client (ask/ask.c:3)" in rows["component:0004"]["why"][0]
    assert "it is empty" in rows["component:0005"]["why"][0]


def test_the_source_can_be_somewhere_else_than_the_run_recorded(tmp_path, capsys) -> None:
    fixture = accepted_fixture(tmp_path, source=HTTP_LOGIN, extra_files=FILES, extra_components=COMPONENTS)
    recorded = fixture.target_root
    moved = recorded.rename(tmp_path / "moved")
    assert main(["--run", str(fixture.run_root), "--target", str(moved)]) == 0
    assert "door/main.c:11 opens a listening or bound socket" in capsys.readouterr().out
    with pytest.raises(SystemExit):
        main(["--run", str(fixture.run_root), "--target", str(recorded)])


def test_new_components_are_read_from_the_sealed_catalog(tmp_path, capsys, monkeypatch) -> None:
    text = "#include <sys/socket.h>\nint serve(int s) {\n  return listen(s, 5);\n}\n"
    (tmp_path / "source/tool").mkdir(parents=True)
    (tmp_path / "source/tool/serve.cpp").write_bytes(text.encode())
    (tmp_path / "run").mkdir()
    record = {"path": "tool/serve.cpp", "sha256": hashlib.sha256(text.encode()).hexdigest(), "size_bytes": len(text),
              "language": "C++", "disposition": "FIRST_PARTY", "generated": False}
    catalog = {"files": (record,), "components": ({"component_id": "component:0001", "root": "app", "manifest": "app/package.json",
                                                   "manifest_sha256": "a" * 64},), "source_fingerprint": "s"}
    monkeypatch.setattr(target_classes, "load_accepted_catalog", lambda run: catalog)
    assert main(["--run", str(tmp_path / "run"), "--target", str(tmp_path / "source"), "--new-components"]) == 0
    assert capsys.readouterr().out.splitlines() == [
        "1 components in the run, 1 more from listening source without a project file", "* component:0002  tool",
        "      tool/serve.cpp:3 listens, accepts or receives datagrams"]
    assert list((tmp_path / "run").iterdir()) == []


def test_the_text_counts_the_changes_and_marks_them() -> None:
    text = list(lines([Row("a", (), ("target:network-service",), 0, 41, ("x.c:3 listens",)),
                       Row("b", ("target:cli",), ("target:cli",), 2, 2, ())]))
    assert text == [
        "2 components, 1 with another class; without a class 1 before and 0 after; applicable controls +41",
        "* a  none -> target:network-service  controls 0 -> 41 (+41)", "      x.c:3 listens",
        "  b  target:cli -> target:cli  controls 2 -> 2 (+0)"]
