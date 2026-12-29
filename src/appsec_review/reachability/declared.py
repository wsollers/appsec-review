"""Turns the operator's list of functions that receive outside data into roots.

The list and its format: ``config/declared_entry_points.py``. The entries are only used through their methods, so
that this package still imports nothing from the rest of the repository when it runs.
"""
from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
import re
from typing import TYPE_CHECKING, Any, NamedTuple

from .store import Function, Gap, Root, clean_path

if TYPE_CHECKING:
    from appsec_review.config.declared_entry_points import DeclaredEntryPoint

MAX_FAMILY = 5000
PROBLEMS = {
    "file_not_in_build": "no function of this build is in such a file",
    "no_such_function": "the file has no such function",
    "only_declared": "the build has only the declaration",
    "too_many_matches": "more functions match than an entry may have, so all of them are only possible input",
    "overload_not_known": "several functions of this name are in the file and parameter_type is not given, "
                          "so they are only possible input",
    "parameter_type_not_checked": "the build doesn't give the parameter types of this function, so it is only possible input",
}
UNMATCHED = ("file_not_in_build", "no_such_function", "only_declared")
_PLAIN = re.compile(r"~?\w+(?:::~?\w+)*")
_ANONYMOUS = re.compile(r"`anonymous[ -]namespace'|\{anonymous\}")
_NOISE = re.compile(r"\[abi:\w+\]|\s+(?=[<(:])|(?<=::)\s+")


def described(problem: Mapping[str, Any]) -> str:
    """One of the ``declared_problems`` of a loaded store, for the operator."""
    found = " matches no function" if problem["reason"] in UNMATCHED else ""
    return f"the declared entry point {problem['function']} in {problem['path']}{found}: {PROBLEMS[problem['reason']]}"


class Problem(NamedTuple):
    """Why an entry has no roots, or only possible ones. ``matched`` counts the functions that this is about."""

    entry: DeclaredEntryPoint
    reason: str
    matched: int = 0


@dataclass(frozen=True, slots=True)
class DeclaredRoots:
    roots: tuple[Root, ...]
    problems: tuple[Problem, ...]

    def gaps(self) -> list[Gap]:
        """The problems as gaps for the store.

        An entry whose file isn't in the build is left out: other builds may have the file, so the caller has to look
        at ``problems`` of all builds.
        """
        return [Gap("input_facts_missing", path="" if "*" in entry.path else entry.path, name=entry.function,
                    detail=f"declared by the operator: {PROBLEMS[reason]}")
                for entry, reason, _ in self.problems if reason != "file_not_in_build"]


class _Match(NamedTuple):
    key: str
    path: str
    line: int
    name: tuple[str, ...]
    parameters: str | None


@dataclass(slots=True)
class _Found:
    file: bool = False
    declared: bool = False
    matches: dict[str, _Match] = field(default_factory=dict)


@dataclass(slots=True)
class _Candidates:
    """The entries for one file, by the last part of the function name."""

    exact: dict[str, list[int]] = field(default_factory=lambda: defaultdict(list))
    patterns: list[int] = field(default_factory=list)


def split_name(text: str) -> tuple[tuple[str, ...], str | None]:
    """The parts of a function name without template arguments, and the text between the parentheses if there is any.

    ``void a::B<int>::run(char*) const`` gives ``("a", "B", "run")`` and ``char*``. Operators have no parts.
    """
    if _PLAIN.fullmatch(text):
        return tuple(text.split("::")), None
    if re.search(r"\boperator\b", text):
        return (), None
    text = _NOISE.sub("", _ANONYMOUS.sub("(anonymous)", text.strip()))
    parts: list[str] = []
    part = ""
    at = 0
    while at < len(text):
        letter = text[at]
        if letter in "<(":
            end = _close(text, at)
            if letter == "(" and not text.startswith("::", end):
                return (*parts, part), text[at + 1:end - 1]
            at = end
        elif text.startswith("::", at):
            if part:
                parts.append(part)
            part, at = "", at + 2
        else:
            if letter.isalnum() or letter in "_~":
                part += letter
            else:   # what came before was the return type
                parts, part = [], ""
            at += 1
    return (*parts, part), None


def special_member(name: str) -> bool:
    """Whether this is a constructor, a destructor or an assignment operator."""
    if name.endswith(("::operator=", "::(unnamed constructor)")):
        return True
    parts = split_name(name)[0]
    if parts:
        return len(parts) > 1 and (parts[-1].startswith("~") or parts[-1] == parts[-2])
    last = name.rpartition("::")[2]     # split_name doesn't take a name apart that has an operator in it
    return last.startswith("~") or re.search(rf"\b{re.escape(last)}(<.*>)?::{re.escape(last)}$", name) is not None


def plain_name(name: str) -> str:
    """A qualified name without template arguments, because one type can be written in several ways."""
    if parts := split_name(name)[0]:
        return "::".join(parts)
    scope, operator, symbol = name.rpartition("operator")
    if not operator:
        return name
    found = re.match(r"\s*(<=>|<<=|<<|<=|<|[^\w\s<]+|[\w: ]+)", symbol)
    return "::".join((*split_name(scope.removesuffix("::"))[0], f"operator{found[1].strip() if found else symbol}"))


def _close(text: str, at: int) -> int:
    """The position after the bracket that closes the one at ``at``."""
    depth = 0
    for end in range(at, len(text)):
        depth += (text[end] in "<(") - (text[end] in ">)" and text[end - 1] != "-")
        if not depth:
            return end + 1
    return len(text)


def declared_roots(entries: Iterable[DeclaredEntryPoint], functions: Iterable[Function], *, windows_paths: bool = False,
                   limit: int = MAX_FAMILY) -> DeclaredRoots:
    """The roots for the functions that the operator listed, and the entries that didn't work out.

    A certain entry gives ``untrusted_input``. An uncertain one, and one with the sender ``local_user``, gives
    ``local_input``: what it calls is then ``unknown`` unless something else proves more.
    ``limit`` is the number of different definitions that one entry may match.
    """
    entries = list(entries)
    found = _match(entries, functions, windows_paths)
    roots: list[Root] = []
    problems: list[Problem] = []
    for entry, state in zip(entries, found, strict=True):
        if not state.matches:
            problems.append(Problem(entry, "only_declared" if state.declared else "no_such_function" if state.file
                                    else "file_not_in_build"))
            continue
        matches = sorted(state.matches.values())
        doubts = _doubts(entry, matches, limit)
        for reason in PROBLEMS:
            if count := sum(doubt == reason for doubt in doubts.values()):
                problems.append(Problem(entry, reason, count))
        roots += (_root(entry, match, doubts.get(match.key)) for match in matches)
    return DeclaredRoots(tuple(roots), tuple(problems))


def _match(entries: list[DeclaredEntryPoint], functions: Iterable[Function], windows_paths: bool) -> list[_Found]:
    found = [_Found() for _ in entries]
    last = [entry.function.rpartition("::")[2] for entry in entries]
    by_path = defaultdict(list)
    for number, entry in enumerate(entries):
        by_path[entry.path].append(number)
    fixed: dict[str, list[int]] = defaultdict(list)
    for path in by_path:
        if "*" not in path:
            fixed[path.lower() if windows_paths else path] += by_path[path]
    patterns = [numbers for path, numbers in by_path.items() if "*" in path]
    files: dict[str, _Candidates | None] = {}
    for key, name, path, line, _, has_body, *_ in functions:
        if path not in files:
            clean = clean_path(path)
            numbers = [*fixed.get(clean.lower() if windows_paths else clean, ()),
                       *(number for group in patterns if entries[group[0]].matches_path(clean, ignore_case=windows_paths)
                         for number in group)]
            files[path] = _Candidates() if numbers else None
            for number in numbers:
                found[number].file = True
                candidates = files[path]
                assert candidates is not None
                (candidates.patterns if "*" in last[number] else candidates.exact[last[number]]).append(number)
        in_file = files[path]
        if in_file is None:
            continue
        parts, parameters = split_name(name)
        for number in (*in_file.exact.get(parts[-1] if parts else "", ()), *in_file.patterns):
            entry = entries[number]
            if not entry.matches_name(parts) or parameters is not None and not entry.matches_parameters(parameters):
                continue
            if has_body:
                found[number].matches[key] = _Match(key, path, line, parts, parameters)
            else:
                found[number].declared = True
    return found


def _doubts(entry: DeclaredEntryPoint, matches: list[_Match], limit: int) -> Mapping[str, str]:
    """The functions of an entry that aren't certainly meant, by key."""
    if len({(match.path, match.line or match.key) for match in matches}) > limit:
        return {match.key: "too_many_matches" for match in matches}
    if entry.parameter_type:
        return {match.key: "parameter_type_not_checked" for match in matches if match.parameters is None}
    if not isinstance(entry.parameter, str) or not entry.parameter:
        return {}
    overloads = defaultdict(set)
    for match in matches:
        overloads[match.path, match.name].add(match.line or match.parameters or match.key)
    return {match.key: "overload_not_known" for match in matches if len(overloads[match.path, match.name]) > 1}


def _root(entry: DeclaredEntryPoint, match: _Match, doubt: str | None) -> Root:
    parameter = "the object itself" if isinstance(entry.parameter, int) else entry.parameter or "not given"
    detail = f"declared by the operator; sender: {entry.sender}; parameter: {parameter}"
    if not entry.certain:
        detail += "; not certain that it reads untrusted data"
    if doubt:
        detail += f"; {PROBLEMS[doubt]}"
    local = entry.sender == "local_user"
    return Root(match.key, "local_input" if local or doubt or not entry.certain else "untrusted_input", "call_path",
                "" if local else "network", detail, match.path, match.line)


__all__ = ["MAX_FAMILY", "PROBLEMS", "DeclaredRoots", "Problem", "declared_roots", "split_name"]
