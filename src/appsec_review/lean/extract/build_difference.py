"""Find the functions for which the build has other code than a model describes.

A model is made without optimization, and without the options that ``job_cpp_compiled_analysis`` left out
of a command. Both can change the source text: an optimization level defines ``__OPTIMIZE__``, and the C
library then supplies other code for calls such as ``htons`` or ``atoi``.

Each file is therefore compiled twice at the build's own level, as the build does it and with the macros
of a build without optimization, and the front-end IR is compared for each function. What the optimizer
makes of that code is not compared. The assumption ``model:front-end-ir`` is about it.
"""

from __future__ import annotations

import re
import shlex
from collections.abc import Callable, Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path

from appsec_review.container_runtime.executor import ContainerExecutor, ImageUnavailableError, Mount
from appsec_review.jobs.compiler_options import OPTIMIZATION
from appsec_review.lean.determination.identity import source_of_unit
from appsec_review.lean.left_files import UnusableFile, read_left_file

from .capture import COMPILERS, SHOWN_OPTIONS, CaptureError, CompileUnit, base_arguments, native_units, remap
from .inventory import Key, Program, UnitDigests
from .llir import IRSyntaxError, Module

#: As for a model, but without the traps and line numbers, which are the same in both variants. An optimizing
#: compiler leaves out constructors and destructors that equal another one, and a model can have them all.
FLAGS = (
    "-g0", "-S", "-emit-llvm", "-Xclang", "-disable-llvm-passes", "-Xclang", "-disable-O0-optnone",
    "-Xclang", "-mno-constructor-aliases", "-fno-discard-value-names", "-w",
)  # fmt: skip
#: What an optimization level defines, set back to what it is without one.
WITHOUT_LEVEL = ("-U__OPTIMIZE__", "-U__OPTIMIZE_SIZE__", "-D__NO_INLINE__=1")
#: Options that mean the same in the tool image. Others can name a path of the build machine, and the
#: compiler accepts some wrong paths without an error.
REPEATABLE = re.compile(rf"{OPTIMIZATION.pattern}|-nostdinc(?:\+\+)?")
#: The answer depends on the optimizer. Without optimization it is always no.
UNDECIDED = "@llvm.is.constant."
#: A contract lists a difference with one of these IDs if the deployed program has other compiled code.
COVERING = ("compiler", "build")
COMMANDS_PER_RUN = 4
REASON_LIMIT = 300

#: A command in terms of the tool image, without ``FLAGS``, and the folder that the build ran it in.
Invocation = tuple[tuple[str, ...], str]
#: Gives the IR of each command, or the error that prevented it.
FrontEnd = Callable[[Sequence[Invocation]], Sequence["str | CaptureError"]]


@dataclass(frozen=True)
class BuildCommand:
    """One command of the build. ``unit`` is the command that a model is made with.

    ``left_out`` has what the build's command has and ``unit`` does not, one shell-quoted text for each
    option. ``compiler`` is the program that the build ran, or None if no record says so.
    """

    unit: CompileUnit
    left_out: tuple[str, ...] = ()
    compiler: str | None = None

    def obstacle(self) -> str | None:
        """Why the build's code cannot be made in the tool image."""
        if self.compiler is None:
            return "the compiler of the build is not recorded"
        if self.compiler not in COMPILERS:
            return f"the build uses another compiler, {self.compiler}"
        others = [option for option in self.left_out if not REPEATABLE.fullmatch(option)]
        return f"it is built with {shown(others)}, which cannot be repeated here" if others else None

    def variants(self, recorded: Mapping[str, str]) -> tuple[Invocation, Invocation]:
        """The command as the build has it, and the same with the source text that is modeled."""
        base = base_arguments(self.unit, recorded)
        level = next((option for option in reversed(self.left_out) if OPTIMIZATION.fullmatch(option)), None)
        built = (*base, *(word for option in self.left_out for word in shlex.split(option)))
        # -Ofast also changes what arithmetic means, so that part of it has to show as a difference.
        modeled = (*base, "-O3" if level == "-Ofast" else level, *WITHOUT_LEVEL) if level else base
        return (built, self.unit.directory), (modeled, self.unit.directory)


def shown(options: Sequence[str]) -> str:
    return ", ".join([*(option[:200] for option in options[:SHOWN_OPTIONS]), *["..."] * (len(options) > SHOWN_OPTIONS)])


@dataclass(frozen=True)
class FileDifference:
    """How the build's code of one file compares with the code that is modeled.

    ``reason`` says why it could not be compared, and then holds for every function of the file.
    Otherwise ``functions`` has the linker names with other code, including those that only one of the two
    defines. ``compared`` has all names that were looked at, or None if both commands are the same. ``path`` is the
    compiled unit, so a file with several versions has one of these for each.
    """

    path: str
    options: tuple[str, ...] = ()
    reason: str | None = None
    functions: frozenset[str] = frozenset()
    compared: frozenset[str] | None = None

    @property
    def same(self) -> bool:
        return self.reason is None and not self.functions

    def about(self, name: str) -> str | None:
        """Why a model of the function ``name`` may not describe the build, or None."""
        reason = self.reason
        if reason is None and self.compared is not None and name not in self.compared:
            reason = f"{name} is missing in the code made for the comparison"
        if reason:
            return f"{source_of_unit(self.path)} could not be compared with the code that the build makes of it: {reason}."
        return self._other_code("this function") if name in self.functions else None

    def about_user(self, name: str) -> str:
        """The same for a function that uses ``name``, one of ``functions`` that has no model of its own."""
        return self._other_code(f"{name}, which this function uses,")

    def _other_code(self, what: str) -> str:
        options = shown(self.options)
        return f"The build compiles {source_of_unit(self.path)} with {options}, which gives {what} other code than a model would have."


def differing(built: str, modeled: str) -> tuple[frozenset[str], frozenset[str]]:
    """The names whose code is not the same in two modules, and all names of functions that ``modeled`` has."""
    new, old = UnitDigests(Module(built)), UnitDigests(Module(modeled))

    def code(unit: UnitDigests, name: str) -> tuple[str, str] | None:
        if name not in unit.m.defines:
            return None
        found = unit.function(name)
        return found.representation, found.types

    names = {name for name in {*new.m.defines, *old.m.defines} if code(new, name) != code(old, name)}
    names |= {name for name, lines in new.m.defines.items() if any(UNDECIDED in line for line in lines)}
    for name in {*new.m.aliases, *old.m.aliases}:
        # The model of a caller calls the target of the alias, so the difference has to show there.
        if len(targets := {new.m.resolve(name), old.m.resolve(name)}) > 1:
            names |= {name, *targets}
    return frozenset(names), frozenset(old.m.defines)


def front_end(executor: ContainerExecutor, source_root: Path, invocations: Sequence[Invocation], work: Path,
              recorded: Mapping[str, str], mounts: Mapping[Path, str]) -> list[str | CaptureError]:
    """Compile each command to front-end IR in the native tool image. ``work`` is the folder for the results."""
    work.mkdir(parents=True, exist_ok=True)
    extra = [Mount(Path(host), target, True) for host, target in mounts.items()]
    visible = ["/target", *(mount.target for mount in extra)]
    rows = []
    for number, (argv, directory) in enumerate(invocations):
        folder = remap(directory, recorded)
        if not any(folder == root or folder.startswith(root + "/") for root in visible):
            folder = "/scratch"
        rows.append({"name": str(number), "argv": [*argv, *FLAGS], "cwd": folder, "output": f"{number:04d}.ll"})
    result = native_units(executor, source_root.resolve(), work, "capture", rows, extra)
    made = {row["name"]: row for row in result["units"]}
    return [read_left_file(work / row["output"]).decode("utf-8", "surrogateescape") if made[row["name"]]["ok"]
            else CaptureError(f"it does not compile: {made[row['name']]['error']}") for row in rows]


@dataclass
class BuildComparison:
    """Compares files of one project with the build's code, each of them once and only if it is asked for.

    ``commands`` has every command of the build for each file.
    """

    commands: Mapping[str, Sequence[BuildCommand]]
    recorded: Mapping[str, str]
    front_end: FrontEnd
    files: dict[str, FileDifference] = field(default_factory=dict)

    def functions(self, program: Program, keys: Collection[Key]) -> tuple[dict[Key, tuple[str, str]], tuple[str, ...]]:
        """For each function that the build may have other code for, the file that shows it and the reason.

        Also gives the files that were compared. ``keys`` are bodies that stand for their copies.
        """
        copies = self._copies(program, keys)
        paths = tuple(sorted({path for found in copies.values() for path, _ in found}))
        self.compare(paths)
        reasons: dict[Key, tuple[str, str]] = {}
        for key, found in copies.items():
            for path, name in found:
                file, code = self.files[path], program.bodies[path, name].definition
                if text := file.about(name):
                    reasons.setdefault(key, (path, text))
                for other in sorted((code.calls | code.addresses) & file.functions):
                    own = program.canonical((path, other))
                    # A caller of a function with a model of its own gets no model because that one gets none.
                    if own in copies:
                        reasons.setdefault(own, (path, str(file.about(other))))
                    else:
                        reasons.setdefault(key, (path, file.about_user(other)))
        return reasons, paths

    def _copies(self, program: Program, keys: Collection[Key]) -> dict[Key, list[Key]]:
        """Each body with those of its copies that are compiled with other options, such as an inline function."""
        copies: dict[Key, list[Key]] = {key: [key] for key in keys}
        settings = {key: {self._settings(key[0])} for key in keys}
        for copy, key in sorted(program.stands_for.items()):
            if key in copies and (found := self._settings(copy[0])) not in settings[key]:
                settings[key].add(found)
                copies[key].append(copy)
        return copies

    def _settings(self, path: str) -> object:
        rows = set()
        for command in self.commands.get(path, ()):
            try:
                argv = base_arguments(command.unit, self.recorded)
            except CaptureError:
                argv = command.unit.argv
            words = tuple(word for word in argv if not f"/{word}".endswith(f"/{source_of_unit(path)}"))
            rows.add((words, command.left_out, command.compiler))
        return frozenset(rows)

    def compare(self, paths: Iterable[str]) -> None:
        """Fill in ``files`` for these paths."""
        batch: dict[str, list[BuildCommand]] = {}
        for path in paths:
            if path in self.files:
                continue
            commands = self.commands.get(path, ())
            reason = next((text for command in commands if (text := command.obstacle())), None)
            different = [command for command in commands if command.left_out]
            if reason or not commands:
                self.files[path] = self._failed(path, reason or "no record has the build's command for it")
            elif not different:
                self.files[path] = FileDifference(path)
            else:
                if batch and sum(map(len, batch.values())) + len(different) > COMMANDS_PER_RUN:
                    self._compile(batch)
                    batch = {}
                batch[path] = different
        if batch:
            self._compile(batch)

    def _options(self, path: str) -> tuple[str, ...]:
        return tuple(dict.fromkeys(option for command in self.commands.get(path, ()) for option in command.left_out))

    def _failed(self, path: str, reason: object) -> FileDifference:
        text = next((line.strip() for line in str(reason).splitlines() if line.strip()), type(reason).__name__)
        return FileDifference(path, self._options(path), text[:REASON_LIMIT].rstrip("."))

    def _compile(self, batch: Mapping[str, Sequence[BuildCommand]]) -> None:
        try:
            wanted = [(path, command.variants(self.recorded)) for path, rows in batch.items() for command in rows]
            made = iter(self.front_end([variant for _, both in wanted for variant in both]))
            results: dict[str, list[tuple[str | CaptureError, str | CaptureError]]] = {path: [] for path in batch}
            for path, _ in wanted:
                results[path].append((next(made), next(made)))
        except (CaptureError, ImageUnavailableError, OSError, UnusableFile) as error:
            self.files.update({path: self._failed(path, error) for path in batch})
            return
        for path, pairs in results.items():
            self.files[path] = self._compared(path, pairs)

    def _compared(self, path: str, pairs: Iterable[tuple[str | CaptureError, str | CaptureError]]) -> FileDifference:
        functions: set[str] = set()
        compared: frozenset[str] | None = None
        for built, modeled in pairs:
            if isinstance(built, CaptureError) or isinstance(modeled, CaptureError):
                return self._failed(path, built if isinstance(built, CaptureError) else modeled)
            try:
                names, seen = differing(built, modeled)
            except (IRSyntaxError, IndexError) as error:
                return self._failed(path, f"the compiled form could not be read: {error}")
            functions |= names
            compared = seen if compared is None else compared & seen
        return FileDifference(path, self._options(path), None, frozenset(functions), compared)
