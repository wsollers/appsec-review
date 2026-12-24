"""Compare what the other projects of the target compile with the code that is modeled.

Two builds of a function count as the same if its own code, all code that it runs and the layout of the types
in it are the same, up to the functions that the contract describes. What differs, or cannot be compared,
becomes a row of the manifest, so that no finding there is refuted by a proof about one of the builds alone.
"""
from __future__ import annotations

from collections import defaultdict, deque
from collections.abc import Collection, Iterable, Mapping, Sequence, Set
from dataclasses import dataclass, field, replace
from functools import cached_property
from pathlib import Path
import shutil
from typing import Any

from appsec_review.jobs.cpp_index_scopes import IndexScope, project_prefix
from appsec_review.lean.determination._fields import plain
from appsec_review.lean.determination.component import ComponentContract
from appsec_review.lean.determination.identity import SnapshotRef, symbol_key
from appsec_review.lean.determination.inventory import CallGraph, CodeLines, FunctionFingerprint
from appsec_review.lean.determination.model import LinkedLibrary, ModelManifest
from appsec_review.lean.determination.other_builds import OtherBuild
from appsec_review.lean.determination.vocabulary import BuildComparisonResult
from appsec_review.lean.extract.build_difference import BuildComparison
from appsec_review.lean.extract.build_image import BuildImageError
from appsec_review.lean.extract.capture import Capture
from appsec_review.lean.extract.inventory import Origins, Program, build_inventory
from appsec_review.lean.extract.manifest import assumption_name, outside_id

from .other_projects import Files, OtherProject, ProjectBuild, build_of, is_project, may_compile
from .project import SYSROOT, NativeTools, Project, compile_project, origins_of

FORCED = ("-include", "-imacros")
INTRINSIC = "llvm."
SHOWN = 3
SHOWN_NAME = 200
REASON = 2000

# A function of ours and one of the other project, by their keys.
Pair = tuple[str, str]


@dataclass(frozen=True)
class Side:
    """The compiled code of one project, and which library file has each function that it only calls."""

    graph: CallGraph
    providers: Mapping[str, str]
    sysroot: str | None = None

    @cached_property
    def at(self) -> Mapping[tuple[str, int], tuple[str, ...]]:
        """The functions of the target that start on each line."""
        found: dict[tuple[str, int], list[str]] = defaultdict(list)
        for key, row in self.graph.rows.items():
            if row.in_target and row.source_path is not None and row.start_line is not None:
                found[row.source_path, row.start_line].append(key)
        return {place: tuple(keys) for place, keys in found.items()}

    @cached_property
    def by_name(self) -> Mapping[str, tuple[str, ...]]:
        found: dict[str, list[str]] = defaultdict(list)
        for key, row in self.graph.rows.items():
            found[row.linkage_name].append(key)
        return {name: tuple(keys) for name, keys in found.items()}


def side(graph: CallGraph, libraries: Iterable[LinkedLibrary], origins: Origins) -> Side:
    root = origins.outside.get(SYSROOT)
    return Side(graph, {symbol: row.sha256 for row in libraries for symbol in row.symbols}, root and root.sha256)


@dataclass(frozen=True)
class Problem:
    """Why two builds of a function are not the same. ``unknown`` means that nobody can tell whether they are."""

    text: str
    unknown: bool = False


PARAMETERS = Problem("has parameters of other types there")
NO_PARAMETERS = Problem("has parameters whose types are not known", unknown=True)


@dataclass
class Pairs:
    """Compares functions of two projects. ``changed`` has those that the other one's optimization level changes."""

    ours: Side
    theirs: Side
    changed: Set[str]
    _steps: dict[Pair, tuple[Problem | None, tuple[tuple[str, Pair], ...]]] = field(default_factory=dict)
    _whole: dict[Pair, tuple[Pair, Problem] | None] = field(default_factory=dict)

    def problems(self, starts: Iterable[Pair], stops: Set[str] = frozenset(),
                 behind: Mapping[str, Sequence[str]] | None = None) -> dict[Pair, tuple[Pair, Problem]]:
        """The pairs that are not the same, each with the closest pair that shows it and what is different there.

        The code of a function in ``stops`` is described, so it may not differ at all. ``behind`` has the functions
        that a model reaches through a pointer.
        """
        users: dict[Pair, list[Pair]] = defaultdict(list)
        described: dict[Pair, list[Pair]] = defaultdict(list)
        bad: dict[Pair, Problem] = {}
        todo = list(dict.fromkeys(starts))
        seen = set(todo)
        while todo:
            pair = todo.pop()
            problem, uses = self._step(pair)
            for key in (behind or {}).get(pair[0], ()) if problem is None else ():
                row = self.ours.graph.rows[key]
                there = [other for other in self.theirs.by_name.get(row.linkage_name, ())
                         if self.theirs.graph.rows[other].source_path == row.source_path]
                if not there:
                    problem = Problem(f"uses {shown(row)}, which is not in that build")
                uses = (*uses, *((row.linkage_name, (key, other)) for other in there))
            if problem is not None:
                bad[pair] = problem
                continue
            for name, used in uses:
                if name in stops:
                    described[used].append(pair)
                    continue
                users[used].append(pair)
                if used not in seen:
                    seen.add(used)
                    todo.append(used)
        for used, (closest, problem) in self._not_whole(described).items():
            text = f"uses {shown(self.ours.graph.rows[used[0]])}, which is only described and "
            if closest != used:
                text += f"runs {shown(self.ours.graph.rows[closest[0]])}, which "
            for pair in described[used]:
                bad.setdefault(pair, Problem(text + problem.text, problem.unknown))
        found = {pair: (pair, bad[pair]) for pair in sorted(bad)}
        queue = deque(found)
        while queue:
            pair = queue.popleft()
            for user in sorted(users[pair]):
                if user not in found:
                    found[user] = found[pair]
                    queue.append(user)
        return found

    def _not_whole(self, pairs: Collection[Pair]) -> dict[Pair, tuple[Pair, Problem]]:
        """Those of ``pairs`` whose code is not the same down to the last function that it calls."""
        if new := sorted(pair for pair in pairs if pair not in self._whole):
            found = self.problems(new)
            self._whole.update((pair, found.get(pair)) for pair in new)
        return {pair: problem for pair in sorted(pairs) if (problem := self._whole[pair]) is not None}

    def parameters(self, pair: Pair) -> Problem | None:
        """What differs in the data that a claim or a condition about the function can name."""
        mine, other = self.ours.graph.rows[pair[0]].interface_sha256, self.theirs.graph.rows[pair[1]].interface_sha256
        return NO_PARAMETERS if mine is None or other is None else PARAMETERS if mine != other else None

    def _step(self, pair: Pair) -> tuple[Problem | None, tuple[tuple[str, Pair], ...]]:
        if pair not in self._steps:
            ours, theirs = self.ours.graph.rows[pair[0]], self.theirs.graph.rows[pair[1]]
            called = _named(self.ours, ours), _named(self.theirs, theirs)
            problem = self._problem(ours, theirs, called)
            uses = () if problem else tuple((name, (mine, other)) for name, keys in sorted(called[0].items())
                                            for mine in keys for other in called[1][name])
            self._steps[pair] = problem, uses
        return self._steps[pair]

    def _problem(self, ours: FunctionFingerprint, theirs: FunctionFingerprint,
                 called: tuple[Mapping[str, Sequence[str]], Mapping[str, Sequence[str]]]) -> Problem | None:
        """What differs in the function itself."""
        if ours.representation_sha256 != theirs.representation_sha256:
            return Problem("has other code there")
        if ours.types_sha256 != theirs.types_sha256:
            return Problem("uses types with another layout there")
        if (called[0].keys() != called[1].keys() or ours.has_indirect_calls != theirs.has_indirect_calls
                or set(ours.external_callees) != set(theirs.external_callees)):
            return Problem("calls functions whose code is not in both builds")
        for name in sorted(ours.external_callees):
            if problem := self._library_problem(name):
                return problem
        if theirs.linkage_name in self.changed:
            return Problem("is changed by the optimization level of that build")
        return None

    def _library_problem(self, name: str) -> Problem | None:
        """What differs in the library that has ``name``. Without the files, only the same system root shows that it is the
        same one."""
        mine, other = self.ours.providers.get(name), self.theirs.providers.get(name)
        if mine is not None and other is not None:
            return Problem(f"calls {name[:SHOWN_NAME]}, which another library file has there") if mine != other else None
        same_root = mine is other and self.ours.sysroot is not None and self.ours.sysroot == self.theirs.sysroot
        if same_root or name.startswith(INTRINSIC):
            return None
        return Problem(f"calls {name[:SHOWN_NAME]}, and it is not known which library file has it", unknown=True)


def _named(build: Side, row: FunctionFingerprint) -> Mapping[str, Sequence[str]]:
    found: dict[str, list[str]] = defaultdict(list)
    for key in row.callees:
        found[build.graph.rows[key].linkage_name].append(key)
    return found


def shown(row: FunctionFingerprint) -> str:
    return row.qualified_name[:SHOWN_NAME]


@dataclass
class OtherCode:
    """What is known about one other project.

    ``failure`` is set if nothing of it can be compared. ``note`` says why it is left out although it is a project.
    ``uncompiled`` has the reason for every file that it compiles and that could not be compared.
    """

    other: OtherProject
    build: ProjectBuild = ProjectBuild()
    pairs: Pairs | None = None
    compiled: tuple[str, ...] = ()
    uncompiled: Mapping[str, str] = field(default_factory=dict)
    failure: str | None = None
    note: str | None = None

    def report(self) -> dict[str, Any]:
        status = "left_out" if self.note else "not_compared" if self.failure else "compared"
        return {"project": self.other.root, "build_unit_id": self.other.build_unit_id, "status": status,
                "reason": self.note or self.failure, "built_in_review": self.other.scope is not None,
                "compiled": list(self.compiled), "not_compiled": dict(self.uncompiled),
                "main_paths": list(self.build.main_paths), "test_programs": list(self.build.tests),
                "generated_sources": list(self.build.generated)}


@dataclass
class OtherProjects:
    """The other projects of the target, compared with one build profile. The work is done when the first rows are read."""

    found: tuple[OtherProject, ...]
    scope: IndexScope
    source_root: Path
    ours: Side
    contracts: Sequence[ComponentContract]
    snapshot: SnapshotRef
    files: Files
    native: NativeTools
    tool_id: str
    work: Path
    errors: list[Exception] = field(default_factory=list)

    @cached_property
    def codes(self) -> tuple[OtherCode, ...]:
        return tuple(self._code(other, self.work / str(number)) for number, other in enumerate(self.found))

    @cached_property
    def goals(self) -> frozenset[str]:
        """The files of the target with a function that the contracts' functions can run."""
        rows = self.ours.graph.rows
        keys = {symbol_key(row.linkage_name, row.unit) for contract in self.contracts for row in contract.functions}
        reached: set[str] = set()
        for key in sorted(keys & rows.keys()):
            if key not in reached:
                reached |= self.ours.graph.closure(key)
        return frozenset(code.source_path for key in reached for code in rows[key].written_at)

    @cached_property
    def tools(self) -> NativeTools:
        """The image for the projects that were not built. It can have packages that the compiler image lacks."""
        return self.native.in_image(self.tool_id) if self.tool_id else self.native

    def _code(self, other: OtherProject, folder: Path) -> OtherCode:
        prefix = project_prefix(other.root)
        if other.included:
            note = "it is part of a larger project, which decides how its files are compiled"
            if not any(path.startswith(prefix) for path in self.goals):
                return OtherCode(other, note=f"{note}; the contracts' functions run no code of it")
            if other.failure or not is_project(other, self.files):
                return OtherCode(other, note=f"{note}; it cannot be built alone")
        if other.failure:
            return OtherCode(other, failure=other.failure)
        try:
            tools = self.native if other.scope is not None else self.tools
            return self._compared(other, build_of(other, self.scope, self.source_root, tools, self.files, folder), tools, folder)
        except Exception as error:  # noqa: BLE001
            reason = one_line(error)
            if other.included:
                return OtherCode(other, note=f"{note}; it cannot be built alone: {reason}")
            self.errors.append(error)
            return OtherCode(other, failure=reason)
        finally:
            shutil.rmtree(folder, ignore_errors=True)

    def _compared(self, other: OtherProject, build: ProjectBuild, tools: NativeTools, folder: Path) -> OtherCode:
        """Compile the files that can have a function of ours, and get ready to compare them."""
        assert build.project is not None
        project = self._part(build.project)
        if not project.commands and not project.failed:
            return OtherCode(other, build)
        captured = compile_project(tools, project, folder / "compiled")
        levels = as_built(project, captured, tools, folder / "as-built")
        program, origins = Program(captured), origins_of(project, tools.image)
        graph = CallGraph(build_inventory(program, self.snapshot, other.root, origins, f"inventory:{other.build_unit_id}"))
        try:
            libraries = tools.libraries(project, program, folder / "libraries")
        except BuildImageError:
            libraries = ()
        done = tuple(sorted(captured.units.keys() - program.incomplete.keys()))
        return OtherCode(other, build, Pairs(self.ours, side(graph, libraries, origins), frozenset(changed(levels, program, done))),
                         done, {path: one_line(reason) for path, reason in sorted(program.incomplete.items())})

    def _part(self, project: Project) -> Project:
        """``project`` with only the files that are, or include, a file with code that the contracts' functions run."""
        wanted = {path for path in {*project.commands, *(row.path for row in project.failed)}
                  if self.included_by(project, path, self.goals)}
        return replace(project, units=tuple(row for row in project.units if row.path in wanted),
                       failed=tuple(row for row in project.failed if row.path in wanted),
                       repeats={path: rows for path, rows in project.repeats.items() if path in wanted},
                       commands={path: rows for path, rows in project.commands.items() if path in wanted})

    def included_by(self, project: Project, path: str, goals: Collection[str]) -> set[str]:
        """Those of ``goals`` that are ``path`` or that its commands may include."""
        starts, unknown = {path}, False
        for command in project.commands.get(path, ()):
            words = command.unit.argv
            for word, following in zip(words, (*words[1:], "")):
                option = next((name for name in FORCED if word.startswith(name)), None)
                if option:
                    named = self.files.by_name.get((word[len(option):] or following).rsplit("/", 1)[-1], ())
                    starts |= {*named}
                    unknown |= not named
        return self.files.reached(starts, goals, any_header=unknown)

    # Results

    def report(self) -> dict[str, Any]:
        configured = any(other.scope is None and not other.failure for other in self.found)
        try:
            image = plain(self.tools.image) if configured else None
        except Exception:  # noqa: BLE001
            image = None  # The projects have the reason.
        return {"image": image, "projects": [code.report() for code in self.codes]}

    def rows(self, manifest: ModelManifest) -> tuple[OtherBuild, ...]:
        """What the other projects compile in the files of ``manifest``."""
        rows = {row for code in self.codes if code.note is None for row in _Rows(self, code, manifest).all()}
        return tuple(sorted(rows, key=lambda row: (
            row.project, row.build_unit_id, row.source_path, row.start_line or 0, row.end_line or 0,
            row.qualified_name or "", row.function_ids, row.result, row.reason or "",
            [(code.source_path, code.start_line, code.end_line) for code in row.code_elsewhere])))


def as_built(project: Project, captured: Capture, tools: NativeTools, work: Path) -> BuildComparison:
    """What the build's options change. A file for which that is unknown is marked as failed in ``captured``."""
    levels = BuildComparison(project.commands, project.recorded, lambda commands: tools.front_end(project, commands, work))
    levels.compare(sorted(path for path, unit in captured.units.items() if not unit.error))
    for path, found in levels.files.items():
        if found.reason:
            captured.units[path] = replace(captured.units[path], ir_sha256=None, ir_path=None, error=found.reason)
    return levels


def changed(levels: BuildComparison, program: Program, paths: Collection[str]) -> Iterable[str]:
    """The functions that the build's optimization level gives other code than the one that is compared."""
    for path in paths:
        yield from levels.files[path].functions
    for path, name in program.bodies:
        if path in paths and (seen := levels.files[path].compared) is not None and name not in seen:
            yield name


@dataclass
class _Rows:
    """The rows of one component for one other project."""

    projects: OtherProjects
    code: OtherCode
    manifest: ModelManifest

    def all(self) -> Iterable[OtherBuild]:
        yield from self.whole_files()
        if self.code.pairs is not None:
            yield from self.functions(self.code.pairs)

    @cached_property
    def paths(self) -> Mapping[str, tuple[str, ...]]:
        """The files of the target with code of the manifest's functions, each with these functions."""
        found: dict[str, set[str]] = defaultdict(set)
        for row in self.manifest.functions:
            if row.outside is None and row.source_path is not None:
                found[row.source_path].add(row.function_id)
            here = self.projects.ours.graph.rows.get(row.key)
            for code in here.code_elsewhere if here else ():
                found[code.source_path].add(row.function_id)
        return {path: tuple(sorted(names)) for path, names in found.items()}

    def whole_files(self) -> Iterable[OtherBuild]:
        """A row for each file that the project may compile without anyone knowing how."""
        code, reasons = self.code, defaultdict(list)
        if code.failure is not None:
            for path in may_compile(code.other, self.projects.files, self.paths.keys()):
                reasons[path].append(code.failure)
        for file, reason in code.uncompiled.items():
            assert code.build.project is not None
            for path in self.projects.included_by(code.build.project, file, self.paths.keys()):
                reasons[path].append(f"{file} cannot be compared: {reason}")
        if code.build.generated:
            for path in self.projects.files.reached((), self.paths.keys(), any_header=True):
                reasons[path].append(f"it compiles files that only its build writes, such as {code.build.generated[0]}")
        for path, texts in reasons.items():
            more = f"; and {len(texts) - SHOWN} more" * (len(texts) > SHOWN)
            yield self._row(path, self.paths[path], BuildComparisonResult.NOT_COMPARED, "; ".join(texts[:SHOWN]) + more)

    def functions(self, pairs: Pairs) -> Iterable[OtherBuild]:
        ours, theirs = pairs.ours, pairs.theirs
        ids = {row.key: row.function_id for row in self.manifest.functions}
        outside = {row.linkage_name: row.key for row in self.manifest.functions if row.outside is not None}
        candidates: dict[str, tuple[str, ...]] = {}
        in_files = {key for key, row in theirs.graph.rows.items() if any(code.source_path in self.paths for code in row.written_at)}
        for key, row in theirs.graph.rows.items():
            here = key in in_files
            if not row.in_target:
                if here or row.linkage_name in outside:
                    candidates[key] = tuple(mine for mine in ours.by_name.get(row.linkage_name, ())
                                            if mine in ids or not ours.graph.rows[mine].in_target)
            elif row.start_line is None:
                if here or row.key in ids:
                    candidates[key] = (row.key,) if row.key in ours.graph.rows else ()
            elif here:
                candidates[key] = tuple(mine for mine in ours.at.get((str(row.source_path), row.start_line), ())
                                        if ours.graph.rows[mine].linkage_name == row.linkage_name)
        found = pairs.problems([(mine, key) for key, keys in sorted(candidates.items()) for mine in keys],
                               self._described(ours), self._behind_pointers(ours))
        equal = {key: [mine for mine in keys if (mine, key) not in found and pairs.parameters((mine, key)) is None]
                 for key, keys in candidates.items()}
        there = {mine for keys in equal.values() for mine in keys}
        for key, keys in candidates.items():
            row = theirs.graph.rows[key]
            if not keys:
                here = ours.at.get((str(row.source_path), int(row.start_line or 0)), ())
                yield self._function(row, sorted(ids[mine] for mine in here if mine in ids), BuildComparisonResult.DIFFERENT,
                                     "only this project compiles this version of the function" if here else
                                     "only this project compiles it")
                continue
            modeled = sorted(mine for mine in keys if mine in ids)
            same = [mine for mine in modeled if mine in equal[key]]
            if same and row.written_at:
                yield self._function(row, sorted(ids[mine] for mine in same), BuildComparisonResult.SAME, None)
            elif modeled and not same and equal[key]:
                # Our build has this version too, but not in the manifest. The row names no function whose own version
                # that project also has, because the code that uses it there is compared by itself.
                if key in in_files:
                    yield self._function(row, sorted(ids[mine] for mine in modeled if mine not in there),
                                         BuildComparisonResult.DIFFERENT, "it is a version of the function that is not modeled")
            elif modeled and not same:
                pair = modeled[0], key
                first, problem = found.get(pair) or (pair, pairs.parameters(pair) or PARAMETERS)
                who = "it" if first[0] == pair[0] else f"it uses {shown(ours.graph.rows[first[0]])}, which"
                yield self._function(row, sorted(ids[mine] for mine in modeled), BuildComparisonResult.NOT_COMPARED
                                     if problem.unknown else BuildComparisonResult.DIFFERENT, f"{who} {problem.text}")

    def _described(self, ours: Side) -> frozenset[str]:
        """The linker names whose code the models replace with a description."""
        used = {name for row in self.manifest.functions for name in row.assumption_ids}
        return frozenset(name for name in ours.by_name if assumption_name(name) in used or outside_id("library", name) in used)

    def _behind_pointers(self, ours: Side) -> Mapping[str, tuple[str, ...]]:
        """The functions that each model reaches and its code does not name."""
        keys = {row.function_id: row.key for row in self.manifest.functions}
        found = {row.key: tuple(sorted({keys[name] for name in row.callees if name in keys} - {*ours.graph.rows[row.key].callees}))
                 for row in self.manifest.functions if row.key in ours.graph.rows}
        return {key: names for key, names in found.items() if names}

    def _function(self, row: FunctionFingerprint, names: Sequence[str], result: BuildComparisonResult,
                  reason: str | None) -> OtherBuild:
        """The row of a function. One without own lines stands at the first of the others that are compiled into it."""
        own = [CodeLines(row.source_path, row.start_line, row.end_line)] if row.source_path and row.start_line and row.end_line else []
        places = (*own, *row.code_elsewhere)
        if not places:
            return self._row(row.unit or self.code.compiled[0], names, BuildComparisonResult.NOT_COMPARED,
                             f"{shown(row)} has no known line there: {reason}")
        return self._row(places[0].source_path, names, result, reason, places, row.qualified_name)

    def _row(self, path: str, names: Sequence[str], result: BuildComparisonResult, reason: str | None,
             places: Sequence[CodeLines] = (), name: str | None = None) -> OtherBuild:
        other, first = self.code.other, places[0] if places else None
        return OtherBuild(other.root, other.build_unit_id, path, first and first.start_line, first and first.end_line, name,
                          tuple(names), result, reason and reason[:REASON], self.code.build.main_paths, tuple(places[1:]))


def one_line(error: object) -> str:
    """The text of an error in one line, without a final period."""
    return " ".join(str(error).split())[:REASON // SHOWN].rstrip(".") or type(error).__name__


def blocked(rows: Iterable[OtherBuild]) -> list[str]:
    """One text for each project with code that differs or could not be compared."""
    found: dict[str, list[OtherBuild]] = defaultdict(list)
    for row in rows:
        if row.result is not BuildComparisonResult.SAME:
            found[row.project].append(row)
    texts = []
    for project, items in sorted(found.items()):
        files = [row for row in items if row.whole_file]
        functions = [row for row in items if not row.whole_file]
        parts = [f"{len(functions)} functions, such as {functions[0].place} ({functions[0].reason})"] if functions else []
        parts += [f"{len(files)} whole files, such as {files[0].place} ({files[0].reason})"] if files else []
        texts.append(f"project {project} of the target also compiles its code, and there it is different or could not be "
                     f"compared in {' and '.join(parts)}. No finding in this code can be refuted")
    return texts
