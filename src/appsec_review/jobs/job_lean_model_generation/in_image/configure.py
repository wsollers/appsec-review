"""Configure one CMake project in the compiler image without building it.

This runs alone in the container. ``/target`` is the target, which is read-only, and ``/scratch`` gets a
``build`` folder and ``result.json``. The argument is the folder of the project.
"""
import json
from pathlib import Path
import subprocess
import sys

BUILD = Path("/scratch/build")
API = ".cmake/api/v1"
SHOWN_OUTPUT = 20_000


def reply(name: str) -> dict:
    return json.loads((BUILD / API / "reply" / name).read_text(encoding="utf-8"))


def targets() -> list[dict]:
    """What CMake says about each target, without what nobody reads."""
    index = reply(max(path.name for path in (BUILD / API / "reply").glob("index-*.json")))
    model = next(reply(row["jsonFile"]) for row in index["objects"] if row["kind"] == "codemodel")
    rows = [reply(row["jsonFile"]) for row in model["configurations"][0]["targets"]]
    return [{
        "id": row["id"], "name": row["name"], "type": row["type"], "installed": "install" in row,
        "sources": [source["path"] for source in row.get("sources", ())],
        "artifacts": [artifact["path"] for artifact in row.get("artifacts", ())],
        "dependencies": [other["id"] for other in row.get("dependencies", ())],
    } for row in rows]


def main(source: str) -> None:
    query = BUILD / API / "query"
    query.mkdir(parents=True)
    (query / "codemodel-v2").touch()
    done = subprocess.run(
        ["cmake", "-S", source, "-B", str(BUILD), "-G", "Unix Makefiles", "-DCMAKE_BUILD_TYPE=Release",
         "-DCMAKE_EXPORT_COMPILE_COMMANDS=ON", "-DCMAKE_C_COMPILER=clang-18", "-DCMAKE_CXX_COMPILER=clang++-18"],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace", check=False)
    result = {"exit_code": done.returncode, "output": done.stdout[-SHOWN_OUTPUT:], "commands": [], "targets": [], "tests": []}
    if not done.returncode:
        commands = BUILD / "compile_commands.json"
        result["commands"] = json.loads(commands.read_text(encoding="utf-8")) if commands.exists() else []
        result["targets"] = targets()
        result["tests"] = [path.read_text(encoding="utf-8", errors="replace")
                           for path in sorted(BUILD.rglob("CTestTestfile.cmake"))]
    Path("/scratch/result.json").write_text(json.dumps(result), encoding="utf-8")


if __name__ == "__main__":
    main(sys.argv[1])
