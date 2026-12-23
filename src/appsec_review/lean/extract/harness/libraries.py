"""Which library files of the image export a function. Runs inside the native tool image."""

from __future__ import annotations

import hashlib
import os
import struct
import subprocess
from pathlib import Path
from urllib.parse import quote

COMPILER = "/usr/bin/clang++-18"
SHARED_OBJECT = 3
FUNCTIONS = frozenset("TWi")


def run(*argv: str) -> str:
    """What a command prints, or nothing when it fails."""
    done = subprocess.run(argv, capture_output=True, text=True, errors="replace", env={**os.environ, "TMPDIR": os.getcwd()})
    return "" if done.returncode else done.stdout


def machine(path: str) -> tuple[int, int] | None:
    """The word size and processor of a shared library, or None for another file, such as a linker script."""
    with open(path, "rb") as f:
        head = f.read(20)
    if len(head) < 20 or head[:4] != b"\x7fELF":
        return None
    kind, processor = struct.unpack("<HH" if head[5] == 1 else ">HH", head[16:20])
    return (head[4], processor) if kind == SHARED_OBJECT else None


def functions(path: str, *options: str) -> set[str]:
    """The functions a program can be linked against. ``name@VERSION`` is only for programs linked earlier."""
    found = set()
    for line in run("/usr/bin/nm", "--defined-only", "--format=posix", *options, path).splitlines():
        name, kind, *_ = [*line.split(), "", ""]
        name, version, _ = name.partition("@")
        if kind in FUNCTIONS and (not version or line.startswith(f"{name}@@")):
            found.add(name)
    return found


def linked(compiler: list[str]) -> list[str]:
    """The files that the compiler links into every program, without being asked to."""
    Path("empty.cpp").write_text("int main() { return 0; }\n")
    trace = run(*compiler, "empty.cpp", "-o", "empty", "-Wl,--trace", "-Wl,--no-as-needed")
    return list(dict.fromkeys(os.path.realpath(line) for line in trace.splitlines() if os.path.isfile(line)))


def nameable(compiler: list[str]) -> list[str]:
    """The files that an option ``-l`` can name."""
    _, _, folders = run(*compiler, "-print-search-dirs").partition("libraries: =")
    found = {}
    for folder in dict.fromkeys(os.path.realpath(row) for row in folders.strip().split(":") if row):
        for name in sorted(os.listdir(folder)) if os.path.isdir(folder) else ():
            path = os.path.realpath(os.path.join(folder, name))
            if name.startswith("lib") and name.endswith(".so") and os.path.isfile(path):
                found.setdefault(name, path)
    return sorted(set(found.values()))


def package(path: str) -> dict | None:
    """The Debian package that owns a file."""
    owners = [line.rpartition(": ")[0] for line in run("/usr/bin/dpkg-query", "-S", path).splitlines()]
    if len(owners) != 1 or ", " in owners[0] or owners[0].startswith("diversion "):
        return None
    row = run("/usr/bin/dpkg-query", "-W", "-f", "${Package}\t${Version}\t${Architecture}", owners[0]).split("\t")
    if len(row) != 3:
        return None
    system = dict(line.split("=", 1) for line in Path("/etc/os-release").read_text().splitlines() if "=" in line)
    name, version, architecture = row
    vendor, release = (system.get(key, "").strip("\"") for key in ("ID", "VERSION_ID"))
    return {"name": name, "version": version, "purl": f"pkg:deb/{vendor}/{quote(name, safe='')}@{quote(version, safe='')}"
                                                       f"?arch={architecture}&distro={vendor}-{release}"}


def choose(wanted: set[str], standard: dict[str, set[str]], archived: set[str], others: dict[str, set[str]]) -> dict[str, list[str]]:
    """The functions to take from each file. One that two files of a group export is left out.

    ``standard`` are the libraries of every program. They come before ``others``, which includes files made to
    stand in for them, such as the runtimes of the sanitizers. ``archived`` functions become part of the program.
    """
    left, result = set(wanted), {}
    for group in (standard, others):
        homes: dict[str, list[str]] = {}
        for path, names in group.items():
            for name in names & left:
                homes.setdefault(name, []).append(path)
        for name, paths in homes.items():
            if len(paths) == 1:
                result.setdefault(paths[0], []).append(name)
        left -= homes.keys() | archived
    return {path: sorted(names) for path, names in result.items()}


def libraries(request: dict) -> dict:
    compiler = [COMPILER, f"--target={request['triple']}"]
    always = linked(compiler)
    standard = {path: functions(path, "-D") for path in always if machine(path)}
    kinds = {machine(path) for path in standard}
    if len(kinds) != 1:
        return {"libraries": []}
    archived = set().union(*(functions(path) for path in always if path.endswith(".a")))
    others = {path: functions(path, "-D") for path in nameable(compiler) if path not in standard and machine(path) in kinds}
    found = choose(set(request["symbols"]), standard, archived, others)
    return {"libraries": [
        {"file": path, "sha256": hashlib.sha256(Path(path).read_bytes()).hexdigest(), "package": package(path), "symbols": names}
        for path, names in sorted(found.items())]}
