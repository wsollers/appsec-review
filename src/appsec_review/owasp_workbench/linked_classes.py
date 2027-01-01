"""Target classes a first-party library takes from the programs that contain it.

Collation derives a target class from what a component's own files do. A library that only offers functions
has nothing of that kind and stays unclassified, although a classified program runs its code. This module
reads what the accepted build descriptions and recorded builds say about linking, follows it from every
program to the libraries inside it, and hands the program's classes down with the facts that show it.

Nodes are build targets, not components, because one build file can declare a server, a tool and the
libraries of both. A library that nothing ties to a classified program keeps its gap. Before that,
:mod:`.service_classes` finds the programs that are network services only through a linked library or a declared
message handler; no other class goes from a library to a program.
"""
from __future__ import annotations

from bisect import bisect_left
from collections import Counter, deque
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from functools import cached_property
import posixpath
import re
from typing import TYPE_CHECKING, Any, cast

from appsec_review.jobs.build_points import (
    _automake_assignments, _automake_product_lists, _automake_values, _cmake_calls, _cmake_dir, _expand, _norm,
)
from appsec_review.jobs.project_sources import PROJECT_SUFFIXES
from appsec_review.retrieval.source_resolution import read_source_bytes
from appsec_review.retrieval.source_text import SourceEncodingError, decode_source_text
from appsec_review.threat_model.contract import FactKind
from appsec_review.threat_model.msbuild_projects import read_build_projects

from . import service_classes

if TYPE_CHECKING:
    from .build_files import BuildFiles

LIBRARY_CLASS = "target:library"
CLI_CLASS = "target:cli"
TEST_CLASS = "target:test-only"
# The classes that open a control family. A library known only from a tool is closed by the tool's class,
# but not while another program with no class also contains it.
ADMITTING = frozenset({"target:web-api", "target:network-service", "target:mobile"})
MAX_PROGRAMS_PER_CLASS = 5
MAX_NAMED = 40
_MAX_TEXT_BYTES = 16_777_216
_MAX_EXPANDED = 200_000
_CHANGED = "target source changed after indexing"
_COMPILED = re.compile(r"\.(?:c|cc|cpp|cxx|c\+\+|m|mm|cu|ixx|cppm|cs|vb|fs)$", re.I)
_LIBRARY_FILE = re.compile(r"\.(?:a|la|lib|dll|dylib|so(?:\.\d+)*)$", re.I)
_VARIABLE = re.compile(r"\$\{([A-Za-z_][\w.-]*)\}")
_OBJECTS_OF = re.compile(r"\$<TARGET_OBJECTS:([^<>]+)>")
_LINK_KEYWORDS = frozenset({"PUBLIC", "PRIVATE", "INTERFACE", "LINK_PUBLIC", "LINK_PRIVATE",
                            "LINK_INTERFACE_LIBRARIES", "OPTIMIZED", "DEBUG", "GENERAL"})
_DISCOVER_TESTS = frozenset({"gtest_discover_tests", "gtest_add_tests", "catch_discover_tests",
                             "doctest_discover_tests"})
_TEST_FRAMEWORK = re.compile(
    r"^(?:-l)?(?:gtest|gmock|catch2|doctest|cppunit|cmocka|criterion|boost_unit_test_framework"
    r"|boost::unit_test_framework)(?:_main|withmain|::\w+)?$", re.I)
_TEST_PROJECT = re.compile(r"Microsoft\.NET\.Test\.Sdk|<IsTestProject>\s*true|UnitTestFramework|UnitTestLibrary"
                           r"|Microsoft\.VisualStudio\.TestTools", re.I)
_TEST_NAME = re.compile(r"(?:^|[/_.-])(?:unit)?tests?(?:[/_.-]|$)", re.I)
_ADDITIONAL = re.compile(r"<AdditionalDependencies\b[^>]*>([^<]*)<|\bAdditionalDependencies\s*=\s*\"([^\"]*)\"")
_MAKEFILES = frozenset({"Makefile", "makefile", "GNUmakefile"})
_MAKE_ASSIGN = re.compile(r"^\s*(?:export\s+|override\s+)?([A-Za-z_][\w.-]*)\s*(\+|:{1,3}|\?)?=\s*(.*)$")
_MAKE_RULE = re.compile(r"^([^\s:=#][^:=#]*?)\s*::?(?!=)\s*([^#;]*)")
_MAKE_CALL = re.compile(r"\$[({]([^(){}$]*)[)}]")
_MAKE_LISTED = re.compile(r"-l\w|\.(?:a|so|o|lo|c|cc|cpp|cxx)\b")


@dataclass(frozen=True, slots=True)
class Target:
    """One thing a build makes, and the components its own code belongs to.

    ``unstated`` marks a project that does not say whether it makes a program or a library.
    """
    key: str
    label: str
    components: tuple[str, ...]
    program: bool = False
    test: bool = False
    unstated: bool = False


@dataclass(frozen=True, slots=True)
class Output:
    """One linked file of a recorded build: the sources compiled into it and the libraries it was linked from."""
    path: str
    program: bool
    sources: tuple[str, ...] = ()
    inputs: tuple[str, ...] = ()


@dataclass(frozen=True)
class BuildFacts:
    """What the accepted inputs say about building, already read. ``owners`` gives a file's components."""
    texts: Mapping[str, str]
    sources: frozenset[str]
    owners: Callable[[str], Iterable[str]]
    manifests: Mapping[str, tuple[str, ...]] = field(default_factory=dict)
    listed: Mapping[str, tuple[str, ...]] = field(default_factory=dict)
    compiled: Mapping[str, int] = field(default_factory=dict)
    outputs: tuple[Output, ...] = ()
    recorded_links: tuple[tuple[str, str], ...] = ()
    unread: tuple[str, ...] = ()

    @cached_property
    def ordered(self) -> tuple[str, ...]:
        return tuple(sorted(self.sources))

    def glob(self, pattern: str) -> list[str]:
        """The sources a wildcard names, searching only below its fixed folder."""
        if "*" not in pattern and "?" not in pattern:
            return [pattern] if pattern in self.sources else []
        fixed = re.split(r"[*?]", pattern, maxsplit=1)[0]
        prefix = fixed[:fixed.rfind("/") + 1]
        first = bisect_left(self.ordered, prefix)
        last = bisect_left(self.ordered, prefix + "\U0010ffff") if prefix else len(self.ordered)
        return _expand(pattern, self.ordered[first:last])


def _stem(name: str) -> str:
    """The bare product name of a target, a library file or a ``-l`` option."""
    name = name.replace("\\", "/").rpartition("/")[2]
    if name.startswith("-l"):
        return name[2:].casefold()
    bare = _LIBRARY_FILE.sub("", name)
    if bare != name:
        return bare.removeprefix("lib").casefold()
    return re.sub(r"\.exe$", "", name, flags=re.I).casefold()


class BuildGraph:
    """Targets and, for each, the targets whose code it contains with the fact that says so."""

    def __init__(self, facts: BuildFacts) -> None:
        self.facts = facts
        self.targets: dict[str, Target] = {}
        self.links: dict[str, dict[str, str]] = {}
        self.names: dict[str, set[str]] = {}
        self.ambiguous: set[str] = set()
        self._shared: list[tuple[str, str, str]] = []

    def add(self, key: str, label: str, components: Iterable[str], *, program: bool = False, test: bool = False,
            unstated: bool = False, names: Iterable[str] = ()) -> None:
        self.targets.setdefault(key, Target(key, label, tuple(sorted(set(components))), program, test, unstated))
        for name in names:
            self.names.setdefault(_stem(name), set()).add(key)

    def link(self, container: str, contained: str, fact: str) -> None:
        if container != contained:
            self.links.setdefault(container, {}).setdefault(contained, fact)

    def named(self, name: str, *, family: str = "", program: bool = False) -> str | None:
        """The one target of this kind of build file with this product name, or None."""
        stem = _stem(name)
        found = [key for key in self.names.get(stem, ())
                 if key.startswith(family) and self.targets[key].program == program]
        if len(found) > 1:
            self.ambiguous.add(stem)
        return found[0] if len(found) == 1 else None

    def home(self, sources: Sequence[str], descriptor: str | None) -> tuple[str, ...]:
        """The components a target belongs to: its build file's, unless all its sources are another's."""
        described = tuple(self.facts.owners(descriptor)) if descriptor is not None else ()
        counts = Counter(owner for path in sources for owner in self.facts.owners(path))
        if not counts:
            return described
        return tuple(item for item in described if counts[item]) or \
            tuple(sorted(item for item, count in counts.items() if count * 2 > len(sources)))

    def compiles(self, key: str, sources: Iterable[str], where: str) -> None:
        """Remember the other components whose own files this target compiles itself."""
        own = self.targets[key].components
        counts = Counter(owner for path in set(sources) & self.facts.sources for owner in self.facts.owners(path))
        for owner, count in counts.items():
            total = self.facts.compiled.get(owner, 0)
            # One shared helper file does not put a whole library into a program.
            if owner not in own and total and count * 2 >= total:
                self._shared.append((key, owner, f"{where} compiles {count} of the {total} source files of {owner}"))

    def finish(self) -> BuildGraph:
        programs = self.program_components()
        for key, owner, fact in sorted(self._shared):
            if owner not in programs:  # two programs that share sources do not contain each other
                self.add(f"sources:{owner}", f"sources of {owner}", (owner,))
                self.link(key, f"sources:{owner}", fact)
        return self

    def program_components(self) -> set[str]:
        return {item for target in self.targets.values() if target.program for item in target.components}


def _msbuild(graph: BuildGraph) -> None:
    facts = graph.facts
    texts = {path: text for path, text in facts.texts.items() if path.lower().endswith(PROJECT_SUFFIXES)}
    if not texts:
        return
    document = {"targets": [{
        "build_unit_id": "accepted-projects", "build_system": "msbuild",
        "build_points": [{"kind": "project", "name": posixpath.basename(path).rpartition(".")[0],
                          "evidence": f"{path}:1", "sources": []} for path in sorted(texts)],
        "descriptor_package": {"documents": [{"path": path, "content": texts[path]} for path in sorted(texts)]}}]}
    projects = [item for item in read_build_projects(document, cast(Any, None)) if item.path is not None]
    for project in projects:
        path = str(project.path)
        components = facts.manifests.get(path) or tuple(facts.owners(path))
        test = bool(_TEST_PROJECT.search(texts[path]))
        graph.add(f"msbuild:{path}", project.name, components, program=test or project.builds is FactKind.PROCESS,
                  test=test, unstated=not test and project.builds is None,
                  names=(f"{name}.lib" for name in project.products))
        graph.compiles(f"msbuild:{path}", [source for item in facts.manifests.get(path, ())
                                           for source in facts.listed.get(item, ())], path)
    for project in projects:
        path, key = str(project.path), f"msbuild:{project.path}"
        for other in project.references:
            graph.link(key, f"msbuild:{other}", f"{path} references {other}")
        for other in project.conditional_references:
            graph.link(key, f"msbuild:{other}", f"{path} references {other} in some configurations")
        for first, second in _ADDITIONAL.findall(texts[path]):
            for name in re.split(r"[;\s]+", first or second):
                if name.lower().endswith(".lib") and "$(" not in name and "%(" not in name:
                    library = graph.named(name, family="msbuild:")
                    if library is not None:
                        graph.link(key, library, f"{path} names {posixpath.basename(name.replace(chr(92), '/'))} "
                                                 "as a linker input")


class _CMakeScope:
    """The variables a CMakeLists.txt sees: its own and those of the folders above it, never evaluated."""

    def __init__(self, folders: Iterable[str]) -> None:
        self.values: dict[str, dict[str, list[str]]] = {folder: {} for folder in folders}

    def above(self, folder: str) -> list[str]:
        chain, current = [], folder
        while True:
            if current in self.values:
                chain.append(current)
            if current == ".":
                return chain
            current = posixpath.dirname(current) or "."

    def put(self, folder: str, name: str, values: Iterable[str]) -> None:
        # Every branch of an if() counts: what any configuration links is a link of the project.
        known = self.values.setdefault(folder, {}).setdefault(name, [])
        known.extend(value for value in dict.fromkeys(values) if value not in known)

    def expand(self, folder: str, tokens: Iterable[str], depth: int = 8) -> list[str]:
        result: list[str] = []
        for token in (part for item in tokens for part in item.split(";") if part):
            names = _VARIABLE.findall(token)
            if not names or depth == 0:
                result.append(token)
                continue
            found = {name: next((self.values[item][name] for item in self.above(folder)
                                 if name in self.values[item]), None) for name in names}
            if token == f"${{{names[0]}}}" and found[names[0]] is not None:
                result.extend(self.expand(folder, found[names[0]] or (), depth - 1))
                continue
            text = token
            for name, values in found.items():
                if values is not None and len(values) == 1:
                    text = text.replace(f"${{{name}}}", values[0])
            result.extend([text] if text == token else self.expand(folder, [text], depth - 1))
        return result


def _cmake(graph: BuildGraph) -> None:
    facts = graph.facts
    calls = {}
    for path in sorted(facts.texts, key=lambda item: (item.count("/"), item)):
        if posixpath.basename(path) == "CMakeLists.txt":
            calls[path] = [(name, args, line) for name, args, line, _condition, _body in _cmake_calls(facts.texts[path])]
    scope = _CMakeScope([posixpath.dirname(path) or "." for path in calls])
    for path, found in calls.items():
        folder = posixpath.dirname(path) or "."
        for name, args, _line in found:
            if name == "project" and args:
                scope.put(folder, "PROJECT_NAME", args[:1])
            elif name == "set" and len(args) >= 2:
                values = args[1:args.index("CACHE")] if "CACHE" in args else args[1:]
                if values and values[-1] == "PARENT_SCOPE":
                    values = values[:-1]
                    scope.put(posixpath.dirname(folder) or ".", args[0], values)
                scope.put(folder, args[0], values)
            elif name == "list" and len(args) >= 3 and args[0].upper() in {"APPEND", "PREPEND"}:
                scope.put(folder, args[1], args[2:])
            elif name == "file" and len(args) >= 3 and args[0].upper() in {"GLOB", "GLOB_RECURSE"}:
                for pattern in args[2:]:
                    glob = _cmake_dir(folder, scope.above(folder)[-1], pattern) if _COMPILED.search(pattern) else None
                    if glob is not None:
                        if args[0].upper() == "GLOB_RECURSE":
                            head, _, tail = glob.rpartition("/")
                            glob = f"{head}/**/{tail}" if head else f"**/{tail}"
                        scope.put(folder, args[1], facts.glob(glob))
    aliases: dict[str, str] = {}
    sources: dict[str, set[str]] = {}
    declared: dict[str, tuple[str, str, str, bool]] = {}
    by_name: dict[str, list[str]] = {}
    pending: list[tuple[str, str, str, str]] = []
    tests: set[str] = set()
    run_as_test: set[str] = set()

    def compiled(folder: str, args: Iterable[str]) -> set[str]:
        root = scope.above(folder)[-1]
        found = set()
        for item in scope.expand(folder, args):
            if _COMPILED.search(item):
                place = _cmake_dir(folder, root, item)
                # A globbed file is already relative to the target, not to this folder.
                found.update([place] if place in facts.sources else [item] if item in facts.sources else [])
        return found

    for path, found in calls.items():
        folder = posixpath.dirname(path) or "."
        for name, args, line in found:
            if not args:
                continue
            target = next(iter(scope.expand(folder, args[:1])), args[0])
            where = f"{path}:{line}"
            if name in {"add_executable", "add_library"}:
                words = {item.upper() for item in args[1:]}
                if "ALIAS" in words:
                    aliases[target] = next(iter(scope.expand(folder, args[-1:])), args[-1])
                elif "IMPORTED" not in words:
                    key = f"cmake:{path}:{target}"
                    if key not in declared:
                        declared[key] = (target, path, where, name == "add_executable")
                        by_name.setdefault(target, []).append(key)
                    sources.setdefault(key, set()).update(compiled(folder, args[1:]))
                    pending.extend((path, target, item, where) for item in _OBJECTS_OF.findall(" ".join(args[1:])))
            elif name == "target_sources":
                for key in by_name.get(target, ()):
                    sources[key].update(compiled(folder, args[1:]))
                pending.extend((path, target, item, where) for item in _OBJECTS_OF.findall(" ".join(args[1:])))
            elif name == "target_link_libraries":
                pending.extend((path, target, item, where) for item in scope.expand(folder, args[1:])
                               if item.upper() not in _LINK_KEYWORDS)
            elif name in _DISCOVER_TESTS:
                tests.add(target)
            elif name == "add_test" and "COMMAND" in args[:-1]:
                run_as_test.update(scope.expand(folder, [args[args.index("COMMAND") + 1]]))
    tests.update(target for _path, target, item, _where in pending if _TEST_FRAMEWORK.match(item))
    for key, (target, path, where, program) in declared.items():
        own = sorted(sources[key])
        # A build may also run the real program as a test, so add_test alone does not make it one.
        test = target in tests or target in run_as_test and (
            bool(_TEST_NAME.search(target)) or bool(own) and all(_TEST_NAME.search(item) for item in own))
        graph.add(key, target, graph.home(own, path), program=program, test=program and test, names=(target,))
        graph.compiles(key, own, where)

    def find(path: str, name: str) -> str | None:
        seen: set[str] = set()
        while name in aliases and name not in seen:
            seen.add(name)
            name = aliases[name]
        found = by_name.get(name, [])
        found = [key for key in found if declared[key][1] == path] or found
        if len(found) > 1:
            graph.ambiguous.add(name)
        if not found and (name.startswith("-l") or _LIBRARY_FILE.search(name)):
            return graph.named(name, family="cmake:")
        return found[0] if len(found) == 1 else None

    for path, target, item, where in pending:
        container, contained = find(path, target), find(path, item)
        if container is not None and contained is not None:
            graph.link(container, contained, f"{where} links {graph.targets[contained].label} into {target}")


def _linked_library(graph: BuildGraph, folder: str, root: str, token: str, family: str) -> str | None:
    """The target a Make or Automake link word names: a library file by its path, else by its product name."""
    token = token.strip("\"'")
    for name in ("top_builddir", "top_srcdir", "abs_top_builddir", "abs_top_srcdir"):
        for form in (f"$({name})/", f"${{{name}}}/"):
            if token.startswith(form):
                folder, token = root, token[len(form):]
    for form in ("$(builddir)/", "$(srcdir)/"):
        token = token.removeprefix(form)
    if token.startswith("-l"):
        return graph.named(token, family=family)
    if not _LIBRARY_FILE.search(token):
        return None
    exact = f"{family}{_norm(folder, token)}"
    return exact if exact in graph.targets else graph.named(token, family=family)


def _top(path: str, folders: set[str]) -> str:
    """The highest folder at or above ``path`` that has the same kind of build file."""
    best = current = posixpath.dirname(path) or "."
    while current != ".":
        current = posixpath.dirname(current) or "."
        best = current if current in folders else best
    return best


def _link_words(graph: BuildGraph, wanted: Iterable[tuple[str, str, str, str, str]], family: str) -> None:
    for key, folder, root, token, where in wanted:
        library = _linked_library(graph, folder, root, token, family)
        if library is not None:
            graph.link(key, library, f"{where} links {graph.targets[library].label} into {graph.targets[key].label}")


def _automake(graph: BuildGraph) -> None:
    facts = graph.facts
    paths = sorted(path for path in facts.texts if posixpath.basename(path) == "Makefile.am")
    folders = {posixpath.dirname(path) or "." for path in paths}
    wanted: list[tuple[str, str, str, str, str]] = []
    for path in paths:
        folder = posixpath.dirname(path) or "."
        assigned = _automake_assignments(facts.texts[path])
        for variable, kind in _automake_product_lists(assigned):
            for product, line, _condition in _automake_values(assigned, variable)[0]:
                place = _norm(folder, product)
                if place is None:
                    continue
                name = re.sub(r"[^A-Za-z0-9_]", "_", product)
                sources = sorted({item for item in (_norm(folder, token) for token, _, _ in
                                                    _automake_values(assigned, f"{name}_SOURCES")[0])
                                  if item is not None and item in facts.sources})
                key, program = f"automake:{place}", kind in {"program", "test_program"}
                links = f"{name}_LIBADD" if not program else f"{name}_LDADD" if f"{name}_LDADD" in assigned else "LDADD"
                tokens = _automake_values(assigned, links)[0]
                graph.add(key, place, graph.home(sources, path), program=program, names=(place,),
                          test=kind == "test_program" or program and any(
                              _TEST_FRAMEWORK.match(_stem(token)) for token, _, _ in tokens))
                graph.compiles(key, sources, f"{path}:{line}")
                wanted.extend((key, folder, _top(path, folders), token, f"{path}:{at}") for token, at, _ in tokens)
    _link_words(graph, wanted, "automake:")


def _make_expand(text: str, variables: Mapping[str, str], folder: str, facts: BuildFacts) -> str:
    """Replace the variables and the few list functions of a Makefile; what stays unknown becomes empty."""
    def value(match: re.Match[str]) -> str:
        inner = match.group(1)
        call, _, rest = inner.partition(" ")
        if call == "wildcard":
            return " ".join(posixpath.relpath(hit, folder) for pattern in rest.split()
                            if (place := _norm(folder, pattern)) is not None for hit in facts.glob(place))
        if call in {"addprefix", "addsuffix"} and "," in rest:
            extra, words = rest.split(",", 1)
            return " ".join(extra + item if call == "addprefix" else item + extra for item in words.split())
        if call == "patsubst" and rest.count(",") >= 2:
            old, new, words = (item.strip() for item in rest.split(",", 2))
        elif ":" in inner and "=" in inner:
            name, _, change = inner.partition(":")
            old, _, new = change.partition("=")
            words = variables.get(name, "")
            if "$" in words:
                words = _make_expand(words, {key: item for key, item in variables.items() if key != name}, folder, facts)
            if "%" not in old:
                old, new = f"%{old}", f"%{new}"
        else:
            return variables.get(inner, "")
        head, _, tail = old.partition("%")
        return " ".join(new.replace("%", item[len(head):len(item) - len(tail)], 1)
                        if item.startswith(head) and item.endswith(tail) and len(item) >= len(head) + len(tail) else item
                        for item in words.split())

    for _ in range(24):
        expanded = _MAKE_CALL.sub(value, text)
        if expanded == text or len(expanded) > _MAX_EXPANDED:
            break
        text = expanded
    return text


def _make_lines(text: str) -> tuple[dict[str, str], list[tuple[int, str, str, list[str]]]]:
    """The variables of a Makefile and its rules as ``(line, targets, prerequisites, recipe)``."""
    variables: dict[str, str] = {}
    rules: list[tuple[int, str, str, list[str]]] = []
    nesting, number = 0, 1
    for line in re.sub(r"\\\n[ \t]*", " \x00", text).split("\n"):
        at, number = number, number + 1 + line.count("\x00")
        line = line.replace("\x00", "")
        if line.startswith("\t"):
            if rules:
                rules[-1][3].append(line)
            continue
        word = line.split(None, 1)[0] if line.strip() else ""
        nesting += (word in {"ifeq", "ifneq", "ifdef", "ifndef"}) - (word == "endif")
        assign = _MAKE_ASSIGN.match(line)
        if assign is not None:
            name, how, value = assign.groups()
            value, before = value.partition(" #")[0].strip(), variables.get(name)
            # What any configuration links is a link of the program, so the branches of a list add up.
            joined = before is not None and (how == "+" or nesting > 0 and bool(_MAKE_LISTED.search(f"{before} {value}")))
            variables[name] = f"{before} {value}" if joined else value
            continue
        rule = _MAKE_RULE.match(line)
        if rule is not None and not line.startswith("."):
            rules.append((at, rule.group(1), rule.group(2), []))
    return variables, rules


def _make(graph: BuildGraph) -> None:
    facts = graph.facts
    paths = sorted(path for path in facts.texts if posixpath.basename(path) in _MAKEFILES)
    folders = {posixpath.dirname(path) or "." for path in paths}
    by_stem: dict[str, set[str]] = {}
    by_name: dict[str, set[str]] = {}
    for source in facts.sources if paths else ():
        by_stem.setdefault(posixpath.splitext(source)[0], set()).add(source)
        by_name.setdefault(posixpath.splitext(posixpath.basename(source))[0], set()).add(source)

    def compiled(folder: str, words: Iterable[str]) -> set[str]:
        found: set[str] = set()
        for word in words:
            place = _norm(folder, word)
            if place is None:
                continue
            if place in facts.sources:
                found.add(place)
            elif place.endswith((".o", ".obj", ".lo")):
                stem = posixpath.splitext(place)[0]
                # Objects often go to a build folder; then only a unique file name below the Makefile counts.
                near = {item for item in by_name.get(posixpath.basename(stem), ())
                        if folder == "." or item.startswith(folder + "/")}
                found |= by_stem.get(stem) or (near if len(near) == 1 else set())
        return found

    wanted: list[tuple[str, str, str, str, str]] = []
    for path in paths:
        folder = posixpath.dirname(path) or "."
        variables, rules = _make_lines(facts.texts[path])
        for at, names, needs, recipe in rules:
            words = _make_expand(" ".join((needs, *recipe)), variables, folder, facts).split()
            sources = compiled(folder, words)
            for name in _make_expand(names, variables, folder, facts).split():
                place = _norm(folder, name)
                library = bool(_LIBRARY_FILE.search(name))
                program = not library and bool(sources) and "-o" in words and "-c" not in words and \
                    posixpath.splitext(name)[1].lower() in {"", ".exe", ".elf", ".bin"}
                if place is None or "%" in name or not (library or program):
                    continue
                key = f"make:{place}"
                graph.add(key, place, graph.home(sorted(sources), path), program=program, names=(place,),
                          test=program and any(_TEST_FRAMEWORK.match(word) for word in words))
                graph.compiles(key, sources, f"{path}:{at}")
                wanted.extend((key, folder, _top(path, folders), word, f"{path}:{at}") for word in words
                              if word.startswith("-l") or _LIBRARY_FILE.search(word))
    _link_words(graph, wanted, "make:")


def _recorded(graph: BuildGraph) -> None:
    """Links a recorded build really made; they need no build file that can be read."""
    outputs = {item.path: item for item in graph.facts.outputs}
    for path, item in sorted(outputs.items()):
        described = graph.named(path, program=item.program)
        sources = sorted(set(item.sources) & graph.facts.sources)
        components = graph.targets[described].components if described is not None else graph.home(sources, None)
        graph.add(f"output:{path}", path, components, program=item.program,
                  test=described is not None and graph.targets[described].test)
        graph.compiles(f"output:{path}", sources, f"the recorded build of {path}")
        if not item.program and described is not None:
            # The recorded file is the declared library, so what that one links is inside it as well.
            graph.link(f"output:{path}", described, f"{path} is the library {graph.targets[described].label}")
    for path, item in sorted(outputs.items()):
        for other in item.inputs:
            if other in outputs:
                graph.link(f"output:{path}", f"output:{other}", f"the recorded link of {path} reads {other}")
    for container, contained in sorted(set(graph.facts.recorded_links)):
        first = graph.named(container, program=not _LIBRARY_FILE.search(container))
        second = graph.named(contained)
        if first is not None and second is not None:
            graph.link(first, second, f"the recorded link of {container} reads {contained}")


def build_graph(facts: BuildFacts) -> BuildGraph:
    graph = BuildGraph(facts)
    for reader in (_msbuild, _automake, _make, _cmake, _recorded):
        reader(graph)
    return graph.finish()


@dataclass(frozen=True, slots=True)
class Containment:
    """One program that contains a library, the classes it hands down and the facts from the one to the other."""
    program: Target
    classes: tuple[str, ...]
    facts: tuple[str, ...]


def containments(graph: BuildGraph, own: Mapping[str, Mapping[str, Any]]) -> dict[str, list[Containment]]:
    """For every component, the programs of other components that contain it, nearest first."""
    result: dict[str, list[Containment]] = {}
    links = {key: sorted(found.items()) for key, found in graph.links.items()}
    for key in sorted(graph.targets):
        program = graph.targets[key]
        if not (program.program or program.unstated):
            continue
        classes = () if program.unstated else (TEST_CLASS,) if program.test else tuple(sorted(
            {tag for item in program.components for tag in own.get(item, ())} - {LIBRARY_CLASS}))
        reached: dict[str, tuple[str, ...]] = {key: ()}
        waiting = deque([key])
        given = set(program.components)
        while waiting:
            current = waiting.popleft()
            for following, fact in links.get(current, ()):
                # A program another project depends on is run or built beside it, never linked into it.
                if following in reached or following not in graph.targets or graph.targets[following].program:
                    continue
                reached[following] = (*reached[current], fact)
                waiting.append(following)
                for component in graph.targets[following].components:
                    if component not in given:
                        given.add(component)
                        result.setdefault(component, []).append(Containment(program, classes, reached[following]))
    return {component: sorted(items, key=lambda item: (len(item.facts), item.program.label, item.program.key))
            for component, items in result.items()}


def _program_name(program: Target) -> str:
    return f"{program.label} ({', '.join(program.components) or 'no component'}" \
        f"{', kind not stated' if program.unstated else ''})"


def _names(values: Iterable[str]) -> str:
    known = sorted(set(values))
    more = len(known) - MAX_NAMED
    return ", ".join(known[:MAX_NAMED]) + (f" and {more} more" if more > 0 else "")


def inherit(components: Sequence[dict[str, Any]], graph: BuildGraph,
            own: Mapping[str, Mapping[str, Any]], first_party: Callable[[str], bool],
            gained: Mapping[str, Sequence[Mapping[str, Any]]] | None = None) -> list[str]:
    """Add the inherited classes to the components that have none of their own; return what stays unknown.

    Only a component without a class, or with nothing but ``target:library``, is touched, so everything that
    is asked about the others stays as it was. The one exception is a library with nothing but ``target:cli``: it
    reads arguments for a program, which says nothing against the network input that a program with an admitting
    class brings to it. ``gained`` holds the classes of :mod:`.service_classes`, which are handed down as well.
    """
    gained = gained or {}
    contained = containments(graph, {cid: {**{item["tag"]: item["label"] for item in gained.get(cid, ())},
                                           **own.get(cid, {})} for cid in {*own, *gained}})
    programs = graph.program_components()
    blocked: dict[str, list[str]] = {}
    for component in components:
        cid = str(component["component_id"])
        classes = set(own.get(cid, ()))
        reads_arguments = classes - {LIBRARY_CLASS} == {CLI_CLASS} and cid not in programs
        if classes - {LIBRARY_CLASS} and not reads_arguments or component.get("tag_records_omitted") \
                or component.get("tag_scan_complete") is False \
                or not any(first_party(path) for path in component.get("paths", ())):
            continue
        found = contained.get(cid, [])
        unclassified = [_program_name(item.program) for item in found if not item.classes]
        given = {tag for item in found for tag in item.classes}
        if reads_arguments:
            given &= ADMITTING
            if not given:
                continue
        if given and (given & ADMITTING or not unclassified):
            component["inherited_target_classes"] = [
                {"tag": tag, "program": item.program.label, "program_components": list(item.program.components),
                 "program_count": sum(tag in other.classes for other in found),
                 "program_class_basis": ["the build declares it as a test program"] if item.program.test else
                 sorted({str(own[owner][tag]) for owner in item.program.components if tag in own.get(owner, {})}
                        or {str(entry["label"]) for owner in item.program.components for entry in gained.get(owner, ())
                            if entry["tag"] == tag}),
                 "facts": list(item.facts)}
                for tag in sorted(given)
                for item in [item for item in found if tag in item.classes][:MAX_PROGRAMS_PER_CLASS]]
        elif classes or cid in gained or cid in programs and not found:
            continue
        else:
            if unclassified:
                blocked[cid] = unclassified
            component["target_class_links"] = {
                "programs_without_class": sorted(set(unclassified))[:MAX_PROGRAMS_PER_CLASS],
                "programs_without_class_count": len(set(unclassified))}
    return _limitations(graph, blocked)


def _limitations(graph: BuildGraph, blocked: Mapping[str, Sequence[str]]) -> list[str]:
    result = []
    if blocked:
        result.append(f"library target classes: {len(blocked)} libraries take no class because a program that contains "
                      f"them has none: libraries {_names(blocked)}; programs "
                      f"{_names(name for names in blocked.values() for name in names)}")
    if graph.facts.unread:
        result.append(f"library target classes: {len(graph.facts.unread)} build files could not be read as accepted "
                      f"text, so their links are unknown: {_names(graph.facts.unread)}")
    if graph.ambiguous:
        result.append(f"library target classes: {len(graph.ambiguous)} linked names match several build targets and "
                      f"were not followed: {_names(graph.ambiguous)}")
    return result


def own_classes(components: Sequence[Mapping[str, Any]]) -> dict[str, dict[str, Any]]:
    """Each component's collation classes with the assignment that says so, read as classification reads them."""
    from .engine import _routing_tag
    result: dict[str, dict[str, Any]] = {}
    for component in components:
        known = result.setdefault(str(component["component_id"]), {})
        for record in component.get("routing_context", ()):
            parsed = _routing_tag(record)
            if parsed is not None and parsed[1] == "derived" and parsed[0].startswith("target:"):
                known.setdefault(parsed[0], record.get("assignment_id") or record.get("identity"))
    return result


def _is_build_file(path: str) -> bool:
    name = posixpath.basename(path)
    return name in _MAKEFILES or name in {"CMakeLists.txt", "Makefile.am"} or path.lower().endswith(PROJECT_SUFFIXES)


def _shards(resolver: Any, name: str, job: str) -> tuple[Mapping[str, Any], ...]:
    return tuple(shard for (index, _), shard in resolver.shards.items()
                 if index == name and shard["producer"]["job"] == job)


def _outputs(resolver: Any) -> tuple[Output, ...]:
    shards = _shards(resolver, "build", "job_cpp_compiled_analysis")
    if not shards:
        return ()
    store = resolver.scope.store
    rows = {row["identity"]: row for row in store.entities(
        shards, kinds=("compile_unit", "object_file", "library", "executable"), limit=None)}
    into: dict[str, set[str]] = {}
    for relation in store.relations(shards, kinds=("COMPILES_TO", "LINKS_INTO")):
        if relation["source_id"] in rows and relation["target_id"] in rows:
            into.setdefault(relation["target_id"], set()).add(relation["source_id"])

    def sources(identity: str) -> set[str]:
        units = {unit for item in into.get(identity, ())
                 for unit in ((item,) if rows[item]["kind"] == "compile_unit" else
                              into.get(item, ()) if rows[item]["kind"] == "object_file" else ())}
        return {str(rows[unit]["payload"].get("target_path")) for unit in units if rows[unit]["kind"] == "compile_unit"}

    def place(identity: str) -> str:
        return str(rows[identity]["payload"].get("path") or rows[identity]["name"])

    return tuple(Output(place(identity), row["kind"] == "executable", tuple(sorted(sources(identity))),
                        tuple(sorted(place(item) for item in into.get(identity, ())
                                     if rows[item]["kind"] == "library")))
                 for identity, row in sorted(rows.items()) if row["kind"] in {"library", "executable"})


def _recorded_links(resolver: Any) -> tuple[tuple[str, str], ...]:
    shards = _shards(resolver, "artifacts", "job_artifact_indexing")
    if not shards:
        return ()
    store = resolver.scope.store
    names = {row["identity"]: str(row["payload"].get("workspace_path") or row["name"])
             for row in store.entities(shards, kinds=("library", "executable"), limit=None)}
    return tuple(sorted({(names[item["target_id"]], names[item["source_id"]])
                         for item in store.relations(shards, kinds=("LINKS_INTO",))
                         if item["exact"] and item["source_id"] in names and item["target_id"] in names}))


def read_facts(resolver: Any, components: Sequence[Mapping[str, Any]]) -> BuildFacts:
    """Read the build files and recorded links of the accepted inputs. A changed file is an error, not a gap."""
    core, scope = resolver.core, resolver.scope
    identities = {source.path: source.identity for source in scope.source_files
                  if _is_build_file(source.path) and resolver._is_first_party(source.path)}
    digests = {row["location"]["path"]: row["location"]["file_sha256"] for row in scope.store.entities(
        _shards(resolver, "source", "job_target_catalog"), kinds=("source_file",), paths=sorted(identities))
        if identities.get(row["location"]["path"]) == row["identity"]} if identities else {}
    texts, unread = {}, sorted(set(identities) - set(digests))
    for path, digest in sorted(digests.items()):
        try:
            texts[path] = decode_source_text(read_source_bytes(
                core.run_root, core.target_root, target_snapshot=scope.target_snapshot, path=path,
                sha256=digest, native=None, limit=_MAX_TEXT_BYTES)).text.replace("\r\n", "\n")
        except (SourceEncodingError, ValueError) as error:
            if str(error) == _CHANGED:
                raise
            unread.append(path)
    known = {str(item["component_id"]) for item in components}
    manifests: dict[str, set[str]] = {}
    for row in scope.store.entities(_shards(resolver, "components", "job_target_catalog"), kinds=("component",),
                                    limit=None):
        manifest, cid = row["payload"].get("manifest"), row["payload"].get("component_id")
        if isinstance(manifest, str) and cid in known:
            manifests.setdefault(posixpath.normpath(manifest), set()).add(cid)
    listed: dict[str, list[str]] = {}
    for path, owners in resolver.project_files().owners.items():
        for owner in owners:
            listed.setdefault(owner, []).append(path)
    sources = frozenset(source.path for source in scope.source_files
                        if _COMPILED.search(source.path) and resolver._is_first_party(source.path))
    return BuildFacts(
        texts, sources, lambda path: resolver.path_owners(path).owners,
        {path: tuple(sorted(items)) for path, items in manifests.items()},
        {owner: tuple(sorted(paths)) for owner, paths in listed.items()},
        {str(item["component_id"]): sum(path in sources for path in item["paths"]) for item in components},
        _outputs(resolver), _recorded_links(resolver), tuple(unread))


def apply_linked_classes(resolver: Any, components: Sequence[dict[str, Any]],
                         handlers: Sequence[Mapping[str, Any]] = (), builds: BuildFiles | None = None) -> list[str]:
    """Add the classes that only links and message handlers show; the returned limitations name what stays open.

    ``handlers`` are the declared message handlers of :mod:`.question_sets`. A component that is still without a class
    gets its reason as ``class_gap``.
    """
    own = own_classes(components)
    first_party = resolver._is_first_party
    settled = all(set(own[str(item["component_id"])]) - {LIBRARY_CLASS} for item in components)
    candidates = {str(item["component_id"]) for item in components if service_classes.may_become_service(
        item, own[str(item["component_id"])], ADMITTING, first_party)}
    if settled and not candidates:
        return []

    def owners(path: str) -> tuple[str, ...]:
        return tuple(resolver.path_owners(path).owners)

    code = service_classes.AcceptedCode(resolver, components, builds)
    try:
        gained = {cid: items for cid, items in service_classes.handler_evidence(handlers, owners, code.is_test).items()
                  if cid in candidates}
        calls = service_classes.call_evidence(code, candidates - set(gained), owners)
        gained |= calls.evidence
        graph = build_graph(read_facts(resolver, components))
        linked = service_classes.linked_evidence(components, graph, own, candidates - set(gained), code, owners)
        gained |= linked.evidence
        for component in components:
            if found := gained.get(str(component["component_id"])):
                component["service_evidence"] = found
        limitations = inherit(components, graph, own, first_party, gained)
        for component in components:
            if _needs_reason(component, own[str(component["component_id"])]):
                component["class_gap"] = service_classes.class_gap(component, code)
    finally:
        code.close()
    return [*([] if settled else limitations), *calls.limitations, *linked.limitations]


def _needs_reason(component: Mapping[str, Any], classes: Mapping[str, Any]) -> bool:
    """No class from anywhere, its tags were read, and it isn't asked about as a network service anyway."""
    from .engine import _receives_requests, _routing_tag
    if classes or component.get("inherited_target_classes") or component.get("service_evidence") \
            or component.get("tag_records_omitted") or component.get("tag_scan_complete") is False:
        return False
    tags = [parsed[0] for record in component.get("routing_context", ()) if (parsed := _routing_tag(record))]
    return not _receives_requests(tags, component.get("graph_context", ()))
