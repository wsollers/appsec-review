"""Line and function attribution over the reviewed snapshot.

Function boundaries come only from accepted Tree-sitter node records; this module never parses
source itself.  Lines are attributed to the change that last touched them through ``git blame`` at the
snapshot commit, so function-level change sets contain only changes with surviving lines.  That is
an under-approximation, recorded as the ``surviving-line`` attribution method.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
import json
from pathlib import Path, PurePosixPath
import re
from typing import Any

from appsec_review.jobs.job_tree_sitter_ast.model import SUPPORTED_LANGUAGES


ATTRIBUTION_IDENTITY = "appsec-review/change-context-attribution/1"
# Grammar node types that delimit a named callable body, by Tree-sitter grammar.
FUNCTION_TYPES = frozenset({
    "function_definition", "function_declaration", "method_declaration", "method_definition",
    "constructor_declaration", "function_item", "generator_function_declaration", "local_function_statement",
})
_NAME_TYPES = frozenset({"identifier", "field_identifier", "qualified_identifier", "property_identifier",
                         "name", "destructor_name", "operator_name", "type_identifier"})
_SAFE_NAME = re.compile(r"[^A-Za-z0-9_:.~<>$-]")
_BLAME_HEADER = re.compile(rb"([0-9a-f]{40}|[0-9a-f]{64}) (\d+) (\d+)(?: \d+)?")
_HUNK = re.compile(rb"@@ -(\d+)(?:,(\d+))? \+\d+(?:,\d+)? @@")
SUPPORTED_CALLABLE_LANGUAGES = SUPPORTED_LANGUAGES
_C_FAMILY_LANGUAGES = frozenset({"C", "C++", "C/C++"})
_PREPROC_GUARDS = frozenset({"preproc_ifdef", "preproc_if"})
_LINKAGE_GUARD_TYPES = frozenset({"preproc_ifdef", "preproc_if", "linkage_specification", "declaration_list"})
_NON_CALLABLE_LANGUAGES = frozenset({
    "Markdown", "YAML", "JSON", "TOML", "XML", "HTML", "CSS", "SQL", "HCL",
    "Terraform", "CMake", "Dockerfile", "Make", "Protobuf", "GraphQL", "Text", "INI",
})
_SUPPORTED_CALLABLE_EXTENSIONS = frozenset({
    ".c", ".h", ".cc", ".cpp", ".cxx", ".hh", ".hpp", ".hxx",
    ".py", ".js", ".ts", ".tsx", ".java", ".kt", ".go", ".rs",
    ".cs", ".rb", ".php", ".sh", ".ps1",
})
_UNSUPPORTED_CALLABLE_EXTENSIONS = frozenset({
    ".swift", ".scala", ".jsx", ".mjs", ".cjs", ".m", ".mm",
    ".ipp", ".inl", ".tpp", ".txx", ".s", ".asm", ".nasm",
    ".dart", ".lua", ".groovy", ".fs", ".vb", ".ex", ".exs",
    ".erl", ".hs", ".ml", ".pl", ".pm",
})


def callable_span_support(path: str, entry: Mapping[str, Any]) -> str:
    """Classify whether Tree-sitter callable spans are ``supported``, ``unsupported``, or ``not_applicable``."""
    if "language" in entry and entry["language"] is not None:
        language = str(entry["language"])
        if language in SUPPORTED_CALLABLE_LANGUAGES:
            return "supported"
        if language in _NON_CALLABLE_LANGUAGES:
            return "not_applicable"
        return "unsupported"
    suffix = PurePosixPath(path).suffix.lower()
    if "language" not in entry and suffix in _SUPPORTED_CALLABLE_EXTENSIONS:
        return "supported"
    if suffix in _UNSUPPORTED_CALLABLE_EXTENSIONS:
        return "unsupported"
    return "not_applicable"


def parse_blame_lines(data: bytes) -> list[tuple[str, str]]:
    """Return ``(commit, author_email)`` for every final line of ``blame --porcelain`` output."""
    authors: dict[str, str] = {}
    lines: list[tuple[str, str]] = []
    current: str | None = None
    for raw in data.split(b"\n"):
        if raw.startswith(b"\t"):
            if current is None:
                raise ValueError("blame line precedes its header")
            lines.append((current, authors.get(current, "")))
            continue
        header = _BLAME_HEADER.fullmatch(raw)
        if header is not None:
            current = header.group(1).decode()
        elif raw.startswith(b"author-mail ") and current is not None:
            authors[current] = raw.split(b" ", 1)[1].strip().strip(b"<>").decode("utf-8", "replace").lower()
    return lines


def parse_blame_commits(data: bytes) -> list[str]:
    """Return the originating commit of each blamed line (any order) for range blames."""
    return [commit for commit, _ in parse_blame_lines(data)]


def parse_old_hunks(data: bytes) -> list[tuple[int, int]]:
    """Return pre-image ``(start, count)`` ranges with at least one removed or modified line."""
    ranges = []
    for raw in data.split(b"\n"):
        match = _HUNK.match(raw)
        if match is None:
            continue
        start, count = int(match.group(1)), int(match.group(2)) if match.group(2) is not None else 1
        if count > 0 and start > 0:
            ranges.append((start, count))
    return ranges


@dataclass
class _FileAstState:
    has_root: bool = False
    root_has_error: bool = False
    root_language: str | None = None
    diagnostics: dict[tuple[int, ...], tuple[bool, bool, str | None]] = field(default_factory=dict)
    linkage_guards: dict[tuple[int, ...], tuple[str, int, int]] = field(default_factory=dict)
    functions: dict[tuple[int, ...], dict[str, Any]] = field(default_factory=dict)
    name_nodes: dict[tuple[int, ...], dict[str, Any]] = field(default_factory=dict)


def _benign_extern_c_guards_structure(state: _FileAstState) -> bool:
    """Check CST structure for Tree-sitter's split ``#ifdef __cplusplus extern \"C\"`` ``#endif`` synthesis."""
    if state.root_language not in _C_FAMILY_LANGUAGES or not state.diagnostics:
        return False
    for ordinal, (is_error, is_missing, kind) in state.diagnostics.items():
        if is_error or not is_missing or kind != "#endif" or len(ordinal) < 4:
            return False
        if any(ordinal[:len(fn_ord)] == fn_ord for fn_ord in state.functions):
            return False
        inner = state.linkage_guards.get(ordinal[:-1])
        decl = state.linkage_guards.get(ordinal[:-2])
        linkage = state.linkage_guards.get(ordinal[:-3])
        outer = state.linkage_guards.get(ordinal[:-4])
        if (
            inner is None or inner[0] not in _PREPROC_GUARDS
            or decl is None or decl[0] != "declaration_list"
            or linkage is None or linkage[0] != "linkage_specification"
            or outer is None or outer[0] not in _PREPROC_GUARDS
        ):
            return False
    return True


def _benign_extern_c_guards_bytes(state: _FileAstState, data: bytes) -> bool:
    for ordinal in state.diagnostics:
        inner = state.linkage_guards[ordinal[:-1]]
        linkage = state.linkage_guards[ordinal[:-3]]
        outer = state.linkage_guards[ordinal[:-4]]
        if b"__cplusplus" not in data[outer[1]:linkage[1]] or b"__cplusplus" not in data[inner[1]:inner[2]]:
            return False
    return True


def _function_name(
    nodes: Mapping[tuple[int, ...], Mapping[str, Any]],
    ordinal: tuple[int, ...],
    data: bytes,
    *,
    children_by_parent: Mapping[tuple[int, ...], Sequence[tuple[int, ...]]] | None = None,
) -> str | None:
    if children_by_parent is None:
        children: Sequence[tuple[int, ...]] = sorted(
            key for key in nodes if len(key) == len(ordinal) + 1 and key[:len(ordinal)] == ordinal
        )
    else:
        children = children_by_parent.get(ordinal, ())
    named = [key for key in children if nodes[key].get("field") == "name"]
    candidate = named[0] if named else None
    if candidate is None:
        # C and C++ nest the name in declarator fields: function_declarator -> identifier.
        cursor = next((key for key in children if nodes[key].get("field") == "declarator"), None)
        for _ in range(4):
            if cursor is None:
                break
            if nodes[cursor]["grammar_native_type"] in _NAME_TYPES:
                candidate = cursor
                break
            if children_by_parent is None:
                next_children: Iterable[tuple[int, ...]] = (
                    key for key in sorted(nodes) if len(key) == len(cursor) + 1 and key[:len(cursor)] == cursor
                )
            else:
                next_children = children_by_parent.get(cursor, ())
            cursor = next((key for key in next_children if nodes[key].get("field") == "declarator"), None)
    if candidate is None:
        return None
    location = nodes[candidate]["location"]
    text = data[int(location["start_byte"]):int(location["end_byte"])][:512].decode("utf-8", "replace")
    return _SAFE_NAME.sub("", text)[:256] or None


def _compile_wanted_path_filter(wanted: Mapping[str, str]) -> re.Pattern[bytes] | None:
    if not wanted:
        return None
    if any('"' in path or "\\" in path or any(ord(ch) < 0x20 for ch in path) for path in wanted):
        return None
    escaped = b"|".join(re.escape(path.encode("utf-8")) for path in sorted(wanted))
    return re.compile(rb'"path"\s*:\s*"(?:' + escaped + rb')"')


def function_spans(records: Iterable[bytes], wanted: Mapping[str, str], target_root: Path) -> tuple[dict[str, list[dict[str, Any]]], dict[str, str]]:
    """Extract callable spans for ``wanted`` paths (path -> accepted sha256) from Tree-sitter JSONL.

    Returns spans per path and a per-path reason for files whose mapping is unreliable.
    """
    wanted_filter = _compile_wanted_path_filter(wanted)
    by_path: dict[str, _FileAstState] = {}
    for line in records:
        stripped = line.strip()
        if not stripped:
            continue
        if (
            wanted_filter is not None
            and stripped.startswith(b"{")
            and stripped.endswith(b"}")
            and b"\\" not in stripped
            and wanted_filter.search(stripped) is None
        ):
            continue
        record = json.loads(stripped)
        path = record.get("path")
        if path not in wanted:
            continue
        if record.get("file_sha256") != wanted[path]:
            raise ValueError("Tree-sitter node hash does not match the accepted file")
        ordinal = tuple(int(item) for item in record["location"]["producer_location"]["ordinal_path"])
        state = by_path.get(path)
        if state is None:
            state = _FileAstState()
            by_path[path] = state
        node_type = record.get("grammar_native_type")
        if ordinal == ():
            state.has_root = True
            state.root_has_error = bool(record.get("has_error"))
            state.root_language = str(record["language"]) if record.get("language") is not None else None
        if record.get("error") or record.get("missing"):
            state.diagnostics[ordinal] = (
                bool(record.get("error")),
                bool(record.get("missing")),
                str(node_type) if node_type is not None else None,
            )
        else:
            state.diagnostics.pop(ordinal, None)
        if node_type in _LINKAGE_GUARD_TYPES:
            guard_loc = record["location"]
            state.linkage_guards[ordinal] = (
                str(node_type),
                int(guard_loc.get("start_byte", 0)),
                int(guard_loc.get("end_byte", 0)),
            )
        else:
            state.linkage_guards.pop(ordinal, None)
        if node_type in FUNCTION_TYPES:
            state.functions[ordinal] = {
                "identity": record["identity"],
                "grammar_native_type": node_type,
                "location": record["location"],
                "language": record.get("language"),
            }
        else:
            state.functions.pop(ordinal, None)
        field_name = record.get("field")
        if field_name in {"name", "declarator"}:
            location = record["location"]
            state.name_nodes[ordinal] = {
                "field": field_name,
                "grammar_native_type": node_type,
                "location": {
                    "start_byte": location.get("start_byte"),
                    "end_byte": location.get("end_byte"),
                },
            }
        else:
            state.name_nodes.pop(ordinal, None)
    spans: dict[str, list[dict[str, Any]]] = {}
    unreliable: dict[str, str] = {}
    root = target_root.resolve()
    for path in sorted(wanted):
        state = by_path.get(path)
        if state is None or not state.has_root:
            unreliable[path] = "function_spans_unavailable"
            continue
        data: bytes | None = None
        if state.root_has_error or state.diagnostics:
            if not _benign_extern_c_guards_structure(state):
                unreliable[path] = "function_parse_diagnostics"
                continue
            data = (root / path).read_bytes()
            if not _benign_extern_c_guards_bytes(state, data):
                unreliable[path] = "function_parse_diagnostics"
                continue
        if data is None:
            data = (root / path).read_bytes()
        children_by_parent: dict[tuple[int, ...], list[tuple[int, ...]]] = {}
        for key in sorted(state.name_nodes):
            if key:
                children_by_parent.setdefault(key[:-1], []).append(key)
        values = []
        for ordinal in sorted(state.functions):
            node = state.functions[ordinal]
            location = node["location"]
            values.append({
                "identity": node["identity"],
                "type": node["grammar_native_type"],
                "name": _function_name(state.name_nodes, ordinal, data, children_by_parent=children_by_parent),
                "ordinal_path": list(ordinal),
                "start_line": int(location["start_line"]),
                "end_line": int(location["end_line"]),
                "location": location,
                "language": node.get("language"),
            })
        spans[path] = values
    return spans, unreliable

def innermost_function(spans: list[Mapping[str, Any]], line: int) -> Mapping[str, Any] | None:
    best = None
    for span in spans:
        if span["start_line"] <= line <= span["end_line"]:
            if best is None or (span["end_line"] - span["start_line"]) < (best["end_line"] - best["start_line"]):
                best = span
    return best
