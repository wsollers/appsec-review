"""Pure complete-source-subject selection; indexed locations are priorities, never proof.

Version 2 (T-5013) adds C and C++ beside Python. Each language has one recogniser module that
parses the accepted bytes once and names complete subjects (functions, the Python module, C/C++
named types). A subject carries its ``language`` so batching, packaging and the model worker consume
Python and C/C++ subjects through the same shape.
"""
from __future__ import annotations

import ast
from dataclasses import dataclass, field
from pathlib import PurePosixPath
import re
from typing import Any, Mapping, Sequence

from ..python_source import parse_python
from . import c_subjects
from .obligations import _FUNCTIONS, _password_comparison, _route, _sql_call
from .standards import digest


SELECTION_RULE = "owasp-complete-source-subjects/2"
DEFAULT_EXCERPT_CHARS = 16_000
_PLAIN_C_IDENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
PYTHON = "python"
C_CPP = c_subjects.LANGUAGE


def max_excerpt_chars(max_lines: int) -> int:
    """Scale the excerpt character bound proportionally above the 120-line baseline."""
    return max(DEFAULT_EXCERPT_CHARS, (max_lines * DEFAULT_EXCERPT_CHARS) // 120)
LANGUAGE_LABELS = {PYTHON: "Python", C_CPP: "C/C++"}
_PYTHON_NAMES = frozenset({"python", "python3"})
_NO_SUBJECT_GAP = {
    PYTHON: "no recognized subject for the four reviewed Python procedures",
    C_CPP: "no recognized subject for the reviewed C/C++ recogniser families",
}


def subject_language(path: str, language: str | None = None) -> str | None:
    """The recogniser language of an accepted source, or None when no recogniser reads it."""
    suffix = PurePosixPath(path.replace("\\", "/")).suffix.lower()
    if suffix == ".py" and (not language or language.lower() in _PYTHON_NAMES):
        return PYTHON
    if c_subjects.is_c_source(path, language):
        return C_CPP
    return None


@dataclass(frozen=True, slots=True)
class SourceSubject:
    kind: str
    name: str
    first: int
    last: int
    ast_sha256: str
    recognized: bool
    language: str = PYTHON
    # Recogniser family -> lines of the recognised code; ``entries`` (C/C++ only) are the input-entry lines.
    families: Mapping[str, tuple[int, ...]] = field(default_factory=dict)
    entries: tuple[int, ...] = ()
    # C/C++ only: lines that merely resemble a family; recorded with it, never a reason to select the subject.
    mentions: Mapping[str, tuple[int, ...]] = field(default_factory=dict)
    # C/C++ only: the lines of the families of ``c_subjects.APART``. They have places of their own in the evidence
    # (``evidence.component_evidence``), so they neither select the subject nor change its record.
    apart: Mapping[str, tuple[int, ...]] = field(default_factory=dict)

    def record(self) -> dict[str, Any]:
        value = {"rule": SELECTION_RULE, "kind": self.kind, "name": self.name,
                 "lines": [self.first, self.last], "ast_sha256": self.ast_sha256, "language": self.language}
        if self.language == C_CPP:
            value["recognisers"] = {
                family: sorted({*self.families.get(family, ()), *self.mentions.get(family, ())})
                for family in sorted({*self.families, *self.mentions})}
            value["entries"] = list(self.entries)
            value["recogniser_version"] = c_subjects.RECOGNISER_VERSION
        return value


def parse_subjects(text: str, *, language: str = PYTHON) -> tuple[SourceSubject, ...]:
    """Parse accepted bytes once; retain original line positions and complete definition spans."""
    if language == PYTHON:
        return _parse_python(text)
    if language == C_CPP:
        return _parse_c(text)
    raise ValueError(f"no subject recogniser for language {language!r}")


def parse_gaps(text: str, *, language: str) -> tuple[str, ...]:
    """Scanner limitations that are not parse failures (C/C++ only; Python raises SyntaxError instead)."""
    return c_subjects.scan(text).gaps if language == C_CPP else ()


def parse_late(text: str) -> tuple[SourceSubject, ...]:
    """The C/C++ definitions that only the second reading of the file finds (``c_heads``)."""
    return _c_subjects(text, c_subjects.scan_late(text).functions, late=True)


def unread_blocks(text: str) -> tuple[tuple[int, int], ...]:
    """First and last line of each C/C++ block with statements that neither reading could name."""
    return c_subjects.scan_late(text).unread


def _parse_c(text: str) -> tuple[SourceSubject, ...]:
    return _c_subjects(text, c_subjects.scan(text).functions)


def _c_subjects(text: str, functions: Sequence[c_subjects.CFunction], *, late: bool = False
                ) -> tuple[SourceSubject, ...]:
    result = []
    for item in functions:
        families = {family: lines for family, lines in item.families.items() if family not in c_subjects.APART}
        result.append(SourceSubject(item.kind, item.name, item.first, item.last,
                                    digest({"c": c_subjects.normalized(text, item, late=late)}), bool(families),
                                    C_CPP, families, item.entries, dict(item.mentions),
                                    {family: lines for family, lines in item.families.items()
                                     if family in c_subjects.APART}))
    return tuple(sorted(result, key=lambda item: (item.first, item.last, item.kind, item.name)))


def _parse_python(text: str) -> tuple[SourceSubject, ...]:
    tree = parse_python(text)
    parents = {child: node for node in ast.walk(tree) for child in ast.iter_child_nodes(node)}
    recognized: dict[ast.AST, dict[str, list[int]]] = {}
    in_file: dict[str, list[int]] = {}
    for node in ast.walk(tree):
        if isinstance(node, _FUNCTIONS) and any(_route(item) for item in node.decorator_list):
            for owner in (node, tree):
                recognized.setdefault(owner, {}).setdefault("python_http_operation/1", []).append(node.lineno)
        for family, found in (("python_sql_call/1", _sql_call(node, parents)),
                              ("python_password_comparison/1", _password_comparison(node, parents))):
            if not found:
                continue
            owner = node
            while owner is not tree and not isinstance(owner, _FUNCTIONS):
                owner = parents[owner]
            recognized.setdefault(owner, {}).setdefault(family, []).append(node.lineno)
            in_file.setdefault(family, []).append(node.lineno)

    result = []
    for node in ast.walk(tree):
        if not isinstance(node, (*_FUNCTIONS, ast.Module)):
            continue
        if isinstance(node, ast.Module):
            kind, name, first, last = "module", "<module>", 1, len(text.splitlines())
            if not last:
                continue
        else:
            names, ancestor = [node.name], node
            while ancestor in parents:
                ancestor = parents[ancestor]
                if isinstance(ancestor, (*_FUNCTIONS, ast.ClassDef)):
                    names.append(ancestor.name)
            kind, name = "function", ".".join(reversed(names))
            first = min(node.lineno, *(item.lineno for item in node.decorator_list)) if node.decorator_list else node.lineno
            last = node.end_lineno
        result.append(SourceSubject(kind, name, first, last,
                                    digest({"ast": ast.dump(node, include_attributes=False)}),
                                    node in recognized,
                                    families={family: tuple(sorted(lines)) for family, lines in (
                                        {**recognized[node], **in_file} if node is tree else recognized[node]
                                    ).items()} if node in recognized else {}))
    return tuple(sorted(result, key=lambda item: (item.first, item.last, item.kind, item.name)))


def _c_direct_call(caller_excerpt: str, callee_name: str) -> bool:
    if callee_name not in caller_excerpt:
        return False
    caller_text = c_subjects.blank_excerpt(caller_excerpt)
    brace = caller_text.find("{")
    if brace < 0:
        return False
    body_start = brace + 1
    body = caller_text[body_start:]
    call = re.search(r"(?<![\w.>:])\b" + re.escape(callee_name) + r"\s*\(", body)
    if call is None or body[:call.start()].rstrip().endswith((".", "->", "::")):
        return False
    shadow = re.compile(r"\b" + re.escape(callee_name) + r"\b")
    if shadow.search(caller_text[:body_start]) or shadow.search(body[:call.start()]):
        return False
    prefix = re.split(r"[;{}]", body[:call.start()])[-1].strip()
    words = prefix.replace("*", " ").replace("&", " ").split()
    if prefix != "return" and words and all(re.fullmatch(r"[A-Za-z_]\w*", word) for word in words):
        return False
    return True


def _c_call_linked(primary: SourceSubject, candidate: SourceSubject, lines: Sequence[str]) -> bool:
    if primary.kind != "function" or candidate.kind != "function":
        return False
    if not _PLAIN_C_IDENT.fullmatch(primary.name) or not _PLAIN_C_IDENT.fullmatch(candidate.name):
        return False
    prim_excerpt = "\n".join(lines[primary.first - 1:primary.last])
    cand_excerpt = "\n".join(lines[candidate.first - 1:candidate.last])
    return _c_direct_call(cand_excerpt, primary.name) or _c_direct_call(prim_excerpt, candidate.name)


def select_subjects(subjects: Sequence[SourceSubject], text: str, *, max_lines: int,
                    hints: Sequence[Mapping[str, Any]] = (), language: str = PYTHON
                    ) -> tuple[list[SourceSubject], list[str]]:
    """Prefer bounded module context for routes, then indexed complete subjects as fallback."""
    lines = text.splitlines()
    excerpt_cap = max_excerpt_chars(max_lines)
    module = next((item for item in subjects if item.kind == "module" and item.recognized), None)
    if (module is not None and module.last - module.first + 1 <= max_lines
            and len("\n".join(lines[module.first - 1:module.last])) <= excerpt_cap):
        return [module], []

    def indexed(subject: SourceSubject) -> bool:
        return any(subject.first <= hint["start_line"] <= hint["end_line"] <= subject.last
                   for hint in hints)

    selected, gaps = [], []
    for subject in sorted((item for item in subjects if item.recognized),
                          key=lambda item: (not indexed(item), item.first, item.last, item.name)):
        if subject.last - subject.first + 1 > max_lines:
            gaps.append(f"{subject.name}: complete subject exceeds max_source_lines; 1 subject omitted")
        elif len("\n".join(lines[subject.first - 1:subject.last])) > excerpt_cap:
            gaps.append(f"{subject.name}: complete subject exceeds excerpt character cap; 1 subject omitted")
        else:
            selected.append(subject)
    if language == C_CPP and selected:
        recognized_selected = tuple(selected)
        for candidate in sorted(
            (item for item in subjects if not item.recognized and item.kind == "function"),
            key=lambda item: (not indexed(item), item.first, item.last, item.name),
        ):
            if candidate.last - candidate.first + 1 > max_lines:
                continue
            if len("\n".join(lines[candidate.first - 1:candidate.last])) > excerpt_cap:
                continue
            if any(_c_call_linked(primary, candidate, lines) for primary in recognized_selected):
                selected.append(candidate)
    if not any(item.recognized for item in subjects):
        gaps.append(_NO_SUBJECT_GAP[language])
    return selected, gaps
