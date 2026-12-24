"""Which library files of the image export a function, and what they import.

Runs inside the native tool image, or alone inside the image that a project was built in.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
from collections import deque
from itertools import takewhile
from pathlib import Path
from urllib.parse import quote

COMPILERS = ("clang++-18", "clang++", "g++", "c++")
SHARED_OBJECT = 3
FUNCTIONS = frozenset("TWi")
IMPORTED = frozenset("Uwv")
NEEDED = re.compile(r"\(NEEDED\).*\[(.+)\]")
SEARCHED = re.compile(r"\((RPATH|RUNPATH)\).*\[(.*)\]")
ORIGIN = re.compile(r"\$(?:ORIGIN\b|\{ORIGIN\})")


def run(*argv: str) -> str:
    """What a command prints, or nothing when it fails."""
    done = subprocess.run(argv, capture_output=True, text=True, errors="replace", env={**os.environ, "TMPDIR": os.getcwd()})
    return "" if done.returncode else done.stdout


def read(*argv: str) -> str:
    """What a command prints. A failure stops everything, because an empty answer would look like an answer."""
    return subprocess.run(argv, capture_output=True, text=True, errors="replace", check=True).stdout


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


def compiler_for(triple: str) -> list[str]:
    """The command of a compiler of this image that links programs for a machine."""
    def machine_of(name: str) -> tuple[str, list[str]]:
        parts = name.strip().split("-")
        return parts[0], parts[-2:]

    for name in COMPILERS:
        path = shutil.which(name)
        if path and "clang" in name:
            return [path, f"--target={triple}"]
        if path and machine_of(run(path, "-dumpmachine")) == machine_of(triple):
            return [path]
    raise ValueError(f"no compiler of the image links programs for {triple}")


def linked(compiler: list[str]) -> list[str]:
    """The files that the compiler links into every program, without being asked to."""
    Path("empty.cpp").write_text("int main() { return 0; }\n")
    trace = run(*compiler, "empty.cpp", "-o", "empty", "-Wl,--trace", "-Wl,--no-as-needed")
    return list(dict.fromkeys(os.path.realpath(line) for line in trace.splitlines() if os.path.isfile(line)))


def folders(compiler: list[str]) -> list[str]:
    """Where the compiler looks for libraries."""
    _, _, listed = run(*compiler, "-print-search-dirs").partition("libraries: =")
    return list(dict.fromkeys(os.path.realpath(row) for row in listed.strip().split(":") if row))


def nameable(compiler: list[str]) -> list[str]:
    """The files that an option ``-l`` can name."""
    found = {}
    for folder in folders(compiler):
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
    compiler = compiler_for(request["triple"])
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


def objects(path: str) -> dict[str, tuple[set[str], set[str]]]:
    """The names that each object in a file defines, and those it imports. An archive has one object per member."""
    found = {} if path.endswith(".a") else {path: (set(), set())}
    here = path
    for line in read("/usr/bin/nm", "--format=posix", "-D" if machine(path) else "-g", path).splitlines():
        if line.startswith(f"{path}[") and line.endswith("]:"):
            here = f"{path}({line[len(path) + 1:-2]})"
            found[here] = (set(), set())
            continue
        name, kind, *_ = [*line.split(), "", ""]
        name, version, _ = name.partition("@")
        if kind in IMPORTED:
            found[here][1].add(name)
        elif not version or line.startswith(f"{name}@@"):
            found[here][0].add(name)
    return found


def located(sonames: list[str], places: list[str]) -> dict[str, str | None]:
    """The file that each of these libraries is, if the image has it."""
    found = {}
    for name in sonames:
        files = (os.path.join(folder, name) for folder in places)
        found[name] = next((os.path.realpath(file) for file in files if os.path.isfile(file)), None)
    return found


def named_folders(dynamic: str, path: str) -> list[str]:
    """Where a library itself says that the ones it asks for are. ``RPATH`` only counts without a ``RUNPATH``."""
    said = dict(SEARCHED.findall(dynamic))
    rows = said.get("RUNPATH", said.get("RPATH", "")).split(":")
    return [ORIGIN.sub(lambda _: os.path.dirname(path), row) for row in rows if row]


def needed(path: str, places: list[str]) -> dict[str, str | None]:
    """The libraries that a shared library asks for, each with its file if the image has it.

    The folders that the library names come first, as in the loader. After one that only the loader can work out,
    such as ``$LIB``, a file found elsewhere could be the wrong one.
    """
    dynamic = read("/usr/bin/readelf", "--wide", "-d", path)
    named = named_folders(dynamic, path)
    clear = list(takewhile(lambda folder: "$" not in folder, named))
    return located(NEEDED.findall(dynamic), clear if len(clear) < len(named) else [*named, os.path.dirname(path), *places])


def imports(request: dict) -> dict:
    """The files that become part of a program, what each of them needs, and which of ``names`` it imports.

    ``always`` are those of every program, and ``homes`` are those that define a given symbol. An object in an
    archive, written ``archive(member)``, only becomes part of a program that needs one of its symbols.
    ``sonames`` are libraries that a finished program asks for. A file ``defines`` one of the names in ``defined``
    only if it is not where the symbol comes from anyway, so ``operator new`` in libstdc++ is not listed.
    """
    compiler = compiler_for(request["triple"])
    always, places, names = linked(compiler), folders(compiler), set(request["names"])
    asked = located(request["sonames"], places)
    kinds = {machine(path) for path in always} - {None}
    if len(kinds) != 1:
        raise ValueError(f"the compiler links no libraries of one kind for {request['triple']}")
    whole = [path for path in always if machine(path) or path.endswith(".o")]
    file_of: dict[str, str] = {}
    known: dict[str, tuple[set[str], set[str]]] = {}

    def add(path: str) -> dict[str, list[str]]:
        found = objects(path)
        file_of.update(dict.fromkeys(found, path))
        known.update(found)
        homes: dict[str, list[str]] = {}
        for name, (defined, _) in found.items():
            for symbol in defined:
                homes.setdefault(symbol, []).append(name)
        return homes

    standard: dict[str, list[str]] = {}
    others: dict[str, list[str]] = {}
    for group, paths in ((standard, [path for path in always if path in whole or path.endswith(".a")]),
                         (others, [path for path in nameable(compiler) if path not in always and machine(path) in kinds])):
        for path in paths:
            for symbol, found in add(path).items():
                group.setdefault(symbol, []).extend(found)
    homes = {symbol: standard.get(symbol) or others[symbol] for symbol in request["symbols"]
             if symbol in standard or symbol in others}
    usual = {symbol: standard.get(symbol) or (found if len(found := others.get(symbol, ())) == 1 else ())
             for symbol in request["defined"]}
    files, digests, packages = {}, {}, {}
    pending = deque([*whole, *(name for found in homes.values() for name in found), *filter(None, asked.values())])
    while pending:
        name = pending.popleft()
        if name in files:
            continue
        if name not in known:
            add(name)
        path, (own, wanted) = file_of[name], known[name]
        needs = needed(path, places) if machine(path) else {
            home: home for symbol in sorted(wanted) for home in standard.get(symbol, ())}
        if path not in digests:
            digests[path] = hashlib.sha256(Path(path).read_bytes()).hexdigest()
        files[name] = {"sha256": digests[path], "imports": sorted(wanted & names),
                       "defines": sorted(symbol for symbol, found in usual.items() if symbol in own and name not in found),
                       "needs": sorted({file for file in needs.values() if file} - {name}),
                       "missing": sorted(soname for soname, file in needs.items() if file is None)}
        if wanted & names:
            if path not in packages:
                packages[path] = package(path)
            files[name]["package"] = packages[path]
        pending += files[name]["needs"]
    return {"always": whole, "homes": homes, "files": files, "sonames": asked}


def main() -> None:
    request = json.loads(Path("request.json").read_text())
    result = {"libraries": libraries, "imports": imports}[request["operation"]](request)
    Path("result.json").write_text(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
