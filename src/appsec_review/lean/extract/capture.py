"""Capture front-end LLVM IR for translation units, using each unit's own compile command.

The IR is taken before any LLVM pass runs. Optimization passes assume undefined behaviour does not
happen, so IR captured after them no longer shows it. A few undefined operations leave no trace in
front-end IR at all; the trap sanitizers named in ``TRAPS`` keep those visible as explicit traps.
"""

from __future__ import annotations

import json
import os
import re
import shlex
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any

from appsec_review.container_runtime.executor import ContainerExecutor, ExecutionRequest, Mount
from appsec_review.jobs.compiler_options import split_code_loading_options
from appsec_review.jobs.precompiled_headers import frontend_headers
from appsec_review.lean.left_files import read_left_file

HARNESS = Path(__file__).resolve().parent / "harness"
TRAPS = "shift-base,bool,enum,return,float-cast-overflow"
CAPTURE_FLAGS = (
    "-g",
    "-S",
    "-emit-llvm",
    "-Xclang",
    "-disable-O0-optnone",
    "-Xclang",
    "-disable-llvm-passes",
    "-Xclang",
    "-fsanitize-address-use-after-scope",
    "-fno-discard-value-names",
    f"-fsanitize={TRAPS}",
    "-fsanitize-trap=all",
    "-w",
)
COMPILERS = {"clang": "clang-18", "clang++": "clang++-18", "clang-18": "clang-18", "clang++-18": "clang++-18"}
WITH_VALUE = {"-o", "-MF", "-MT", "-MQ"}
DROPPED = {"-c", "-MD", "-MMD", "-MP", "-S", "-emit-llvm"}
INCLUDED_HEADER = re.compile(r"(?:-include(?!-pch$)|--include=)(.+)", re.S)
PRECOMPILED = "-include-pch"
SHOWN_OPTIONS = 5
#: A container run begins no other file after this time. Each command in it may take another 300 seconds,
#: and ``tool.toml`` of the image ends the run after 600.
START_SECONDS = 240


class CaptureError(Exception):
    pass


@dataclass(frozen=True)
class CompileUnit:
    """One translation unit. ``path`` is relative to the source root.

    ``removed`` has the options that an earlier job took out of the build's command. ``outputs`` are the object
    files that the build made with it.
    """

    path: str
    directory: str
    argv: tuple[str, ...]
    removed: tuple[str, ...] = ()
    outputs: tuple[str, ...] = ()


@dataclass(frozen=True)
class CapturedUnit:
    path: str
    argv: tuple[str, ...]
    cwd: str
    ir_sha256: str | None
    ir_path: Path | None
    error: str = ""

    def text(self) -> str:
        if self.ir_path is None:
            raise CaptureError(f"{self.path} did not compile: {self.error}")
        return self.ir_path.read_text()


@dataclass
class Capture:
    """The compiled form of a build.

    ``programs`` has, for each unit, the programs that its object file can be part of, and whether it
    certainly is. A unit that is missing there can be part of any program.
    """

    source_root: Path
    compilers: dict[str, str]
    units: dict[str, CapturedUnit] = field(default_factory=dict)
    mounts: dict[str, str] = field(default_factory=dict)
    programs: Mapping[str, Mapping[str, bool]] = field(default_factory=dict)


def read_compile_commands(path: Path, source_root: str | Path) -> list[CompileUnit]:
    """Units of a ``compile_commands.json`` whose source file lies under ``source_root``.

    ``source_root`` is the root as the database records it, which need not exist on this host.
    """
    root = str(source_root).rstrip("/")
    units: dict[str, CompileUnit] = {}
    for row in json.loads(path.read_text()):
        file = PurePosixPath(row["directory"]) / row["file"]
        if not str(file).startswith(root + "/"):
            continue
        name = str(file)[len(root) + 1 :]
        argv = row.get("arguments") or shlex.split(row["command"])
        if name in units and units[name].argv != tuple(argv):
            raise CaptureError(f"{name} is compiled more than once with different arguments")
        units[name] = CompileUnit(name, row["directory"], tuple(argv))
    return [units[k] for k in sorted(units)]


PATH_ARGUMENT = re.compile(
    r"(-I|-L|-iquote|-isystem|-idirafter|-include|-imacros|--sysroot=|-D\w+=\\?\"?|-f[\w-]+=(?:[^=/]*=)?)?(/.*)", re.S
)


def remap(text: str, roots: Mapping[str, str]) -> str:
    """Rewrite a path, or an option that carries one, from its recorded to its mounted location."""
    m = PATH_ARGUMENT.fullmatch(text)
    if m:
        for host in sorted(roots, key=len, reverse=True):
            if m.group(2) == host or m.group(2).startswith(host + "/"):
                return (m.group(1) or "") + roots[host] + m.group(2)[len(host) :]
    return text


def past_the_driver(arguments: Sequence[str]) -> list[str]:
    """The same options, with each header that they include handed to Clang's front end directly.

    For ``-include H``, Clang's driver loads ``H.pch`` or ``H.gch`` instead if there is one next to ``H``. That fits
    only the options it was made with, for example the build's optimization level. The front end includes the text.
    The headers go first, because the front end handles them in order and the driver's own would have preceded them.
    """
    headers: list[str] = []
    rest: list[str] = []
    given = iter(arguments)
    for argument in given:
        if argument in ("-include", "--include"):
            headers += [value for value in (next(given, None),) if value is not None]
        elif (found := INCLUDED_HEADER.fullmatch(argument)) is not None:
            headers.append(found[1])
        else:
            rest.append(argument)
            if argument == "-Xclang":
                rest += [value for value in (next(given, None),) if value is not None]
    return [*frontend_headers(headers), *rest]


def base_arguments(unit: CompileUnit, roots: Mapping[str, str]) -> tuple[str, ...]:
    """The unit's own compile command, with output options removed and host paths remapped.

    A command with an option that loads code or reads more options from a file is refused. Such an option
    can change the program, so IR made without it might describe another one. So is one that loads a
    precompiled header: the C++ job includes its text instead wherever the command names that.
    """
    name = PurePosixPath(unit.argv[0]).name
    if name not in COMPILERS:
        raise CaptureError(f"{unit.path}: compiler {name} is not available in the tool image")
    refused = sorted({*unit.removed, *split_code_loading_options(unit.argv[1:])[1],
                      *(option for option in unit.argv[1:] if PRECOMPILED in option)})
    if refused:
        shown = [option[:200] for option in refused[:SHOWN_OPTIONS]] + ["..."] * (len(refused) > SHOWN_OPTIONS)
        raise CaptureError(f"{unit.path}: the build compiles it with options that can change the program and are "
                           f"not used here: {', '.join(shown)}")
    out = [COMPILERS[name]]
    args = iter(past_the_driver(unit.argv[1:]))
    for a in args:
        if a in WITH_VALUE:
            next(args, None)
        elif a not in DROPPED:
            out.append(remap(a, roots))
    return tuple(out)


def native_request(
    executor: ContainerExecutor,
    source_root: Path,
    work: Path,
    request: Mapping[str, Any],
    mounts: Sequence[Mount] = (),
    memory: str | None = None,
) -> dict[str, Any]:
    """Run ``native_driver.py`` in the native tool image with ``work`` as its directory."""
    (work / "request.json").write_text(json.dumps(request, sort_keys=True))
    result = work / "result.json"
    result.unlink(missing_ok=True)
    done = executor.execute(
        ExecutionRequest(
            tool_id="tool-native-cpp",
            argv=("/usr/bin/python3", "/lx/native_driver.py"),
            target_root=source_root,
            scratch_root=work,
            extra_mounts=(Mount(HARNESS, "/lx", True), *mounts),
            working_directory="/scratch",
            **({"memory": memory, "memory_swap": memory} if memory else {}),
        )
    )
    if not os.path.lexists(result):
        raise CaptureError(f"native tool run failed: {done.terminal_status} (exit {done.exit_code})")
    return json.loads(read_left_file(result))


def native_units(
    executor: ContainerExecutor,
    source_root: Path,
    work: Path,
    operation: str,
    units: Sequence[Mapping[str, Any]],
    mounts: Sequence[Mount] = (),
    memory: str | None = None,
) -> dict[str, Any]:
    """Run ``operation`` on each unit, in as many container runs as the time limit of one makes necessary.

    The files of an earlier run get its number in front, so ``work`` has the receipt of each.
    """
    made: list[dict[str, Any]] = []
    compilers: dict[str, str] = {}
    left, runs = list(units), 0
    while True:
        part = native_request(executor, source_root, work,
                              {"operation": operation, "units": left, "seconds": START_SECONDS}, mounts, memory)
        made += part["units"]
        compilers |= part.get("compilers", {})
        names = {row["name"] for row in part["units"]}
        rest = [row for row in left if row["name"] not in names]
        if not rest:
            return {"compilers": compilers, "units": made}
        if len(rest) == len(left):
            raise CaptureError(f"native tool run did none of the {len(left)} files that it was given")
        left, runs = rest, runs + 1
        for name in ("request.json", "result.json", "execution.json"):
            if os.path.lexists(work / name):
                (work / name).rename(work / f"{runs}-{name}")


def capture(
    executor: ContainerExecutor,
    source_root: Path,
    units: Iterable[CompileUnit],
    work: Path,
    recorded: Mapping[str, str] | None = None,
    mounts: Mapping[Path, str] | None = None,
) -> Capture:
    """Compile ``units`` to IR under ``work``.

    ``source_root`` is mounted at ``/target``. ``recorded`` maps the paths used in the compile
    commands to container paths; by default they are the host paths of ``source_root``. ``mounts``
    adds read-only folders, such as a build directory with generated headers.
    """
    source_root = source_root.resolve()
    work.mkdir(parents=True, exist_ok=True)
    roots = dict(recorded or {str(source_root): "/target"})
    extra = [Mount(Path(h), t, True) for h, t in (mounts or {}).items()]
    visible = ["/target", *(m.target for m in extra)]
    rows, base = [], {}
    failed: dict[str, CapturedUnit] = {}
    for n, u in enumerate(sorted(units, key=lambda u: u.path)):
        cwd = remap(u.directory, roots)
        if not any(cwd == t or cwd.startswith(t + "/") for t in visible):
            cwd = "/scratch"
        try:
            argv = base_arguments(u, roots)
        except CaptureError as e:
            failed[u.path] = CapturedUnit(u.path, u.argv, cwd, None, None, str(e))
            continue
        base[u.path] = (argv, cwd, f"{n:04d}.ll")
        rows.append({"name": u.path, "argv": [*argv, *CAPTURE_FLAGS], "cwd": cwd, "output": f"{n:04d}.ll"})
    result = native_units(executor, source_root, work, "capture", rows, extra)
    out = Capture(source_root, result["compilers"], failed, {str(m.source): m.target for m in extra})
    for r in result["units"]:
        argv, cwd, name = base[r["name"]]
        path = work / name if r["ok"] else None
        out.units[r["name"]] = CapturedUnit(r["name"], argv, cwd, r["sha256"], path, r["error"])
    return out
