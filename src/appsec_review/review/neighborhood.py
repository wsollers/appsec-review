"""Package neighborhood (``package-neighborhood/3``, docs/architecture/review-protocol-v2.md section 4).

The neighborhood is the part of a review package that is selected around the lead. Its ``bound`` says how:

* ``dataflow_path``: the lead has correlated dataflow paths. The flows are those paths; the callers and
  callees are only the call sites between functions on the paths; the entries, sinks, guards and ranges are
  the paths' own; and ``slice`` holds the composed program slice (``review.slicing``) the view renders.
* ``call_depth``: no correlated path. The neighborhood is selected by *location and function scope*: the
  lead's function, every sink, range and guard fact in it, the callers and callees of the function to the
  configured call depth, and the flow and entry facts that touch those sinks. ``slice`` is null. When the
  lead's own observation reported path steps, ``tool_path`` (``review.tool_paths``) carries them, bounded.

Either way the record holds the build command summary of the compilation that owns the file and the other
observations at the same line. This module holds the pure pieces: the neighborhood record, the build summary,
and the source-text helpers the model-facing view uses (function extent, type names).
``GraphContext.neighborhood`` in ``review.packages`` selects the rows; ``review.package_view`` renders them.

Everything stored here is an identity plus a one-line summary (``review.fact_summary``); source text is read
when a cell's view is built, from the accepted source index and verified against the file hash recorded in
the package. Bounds are the code-graph settings (``max_call_depth``, ``max_neighbors_per_function``,
``max_paths_per_sink``, ``max_guards_per_sink``); whatever a bound removes is counted in ``omitted``.
"""
from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
import re
from typing import Any

from appsec_review.indexing.compile_facts import (
    BUILD_FACT_TYPES, NOT_RECORDED, commands_for, flag_facts, sources_of)
from appsec_review.review.scope import AcceptedScope
from appsec_review.review.slicing.spans import MAX_FUNCTION_LINES, text_extent

NEIGHBORHOOD_RULE = "appsec-review/package-neighborhood/3"
BUILD_RULE = "appsec-review/package-build-summary/1"
SECTIONS = ("sinks", "ranges", "guards", "callers", "callees", "flows", "entries", "corroboration")
# Token kinds of an ordered build command (``indexing.build_facts.classify_command``) shown as flags, the kinds
# that say most about the program first: these are kept when a command has more than the bound.
_FLAG_KINDS = ("security_flag", "language_standard", "optimization", "debug", "flag", "define", "undefine", "warning")
MAX_BUILD_FLAGS = 48


def empty_record(depth: int) -> dict[str, Any]:
    return {"rule": NEIGHBORHOOD_RULE, "call_depth": depth, "function": None,
            **{section: [] for section in SECTIONS}, "build": None,
            "chain": {"reached": False, "depth_limit": depth, "hops": [], "entries": []},
            "omitted": {section: 0 for section in SECTIONS},
            "bound": {"kind": "call_depth", "paths": [], "call_depth": depth}, "slice": None}


@dataclass(frozen=True, slots=True)
class NeighborhoodRow:
    """One neighborhood entry: a logical identity, its context role, and a fact summary."""

    ref: str
    role: str
    summary: str
    line: int | None = None
    extra: Mapping[str, Any] = field(default_factory=dict)

    def record(self) -> dict[str, Any]:
        return {"ref": self.ref, "line": self.line, "summary": self.summary, **self.extra}


class BuildContext:
    """Accepted ``build_provenance`` command facts indexed by the source files they compile."""

    def __init__(self, scope: AcceptedScope):
        self.by_path: dict[str, list[tuple[str, str, Mapping[str, Any]]]] = defaultdict(list)
        shards = scope.select(lambda shard: shard["name"] == "precomputed" and
                              (shard.get("producer") or {}).get("query_set") == "build_provenance")
        self.available = bool(shards)
        for row in scope.store.entities(shards, kinds=("precomputed_fact",)):
            payload = row["payload"] if isinstance(row["payload"], Mapping) else {}
            if payload.get("fact_type") not in BUILD_FACT_TYPES:
                continue
            result = payload.get("result") if isinstance(payload.get("result"), Mapping) else {}
            for path in sources_of(result):
                self.by_path[path].append((str(row["identity"]), str(payload["fact_type"]), result))

    def summary(self, path: str | None) -> dict[str, Any] | None:
        """The compiler, ordered flags and hardening flags of the first (by identity) build fact for ``path``."""
        found = flag_facts(self.by_path.get(str(path), ()), lambda item: item[1]) if path else []
        actions = sorted(found, key=lambda item: item[0])
        if not actions:
            return None
        identity, fact_type, result = actions[0]
        # An action that names no command for this file still says what the whole action used.
        commands = commands_for(fact_type, result, (str(path),)) or commands_for(fact_type, result, sources_of(result))
        tokens = [token for command in commands for token in command.get("ordered_tokens", ())
                  if isinstance(token, Mapping)]
        flags: dict[str, int] = {}
        for token in tokens:
            value = token.get("safe_value")
            if token.get("kind") in _FLAG_KINDS and isinstance(value, str):
                flags.setdefault(value, _FLAG_KINDS.index(token["kind"]))
        kept = set(sorted(flags, key=flags.__getitem__)[:MAX_BUILD_FLAGS])
        shortened = any(command.get("omitted_tokens") for command in commands)
        native = result.get("native_options_recorded", True)
        compiler = next((str(token["safe_value"]) for token in tokens
                         if token.get("kind") == "tool" and token.get("safe_value")), None) or result.get("tool")
        security = sorted({str(item) for item in result.get("security_flags", ()) if isinstance(item, str)})
        return {"rule": BUILD_RULE, "ref": identity, "compiler": compiler if isinstance(compiler, str) else None,
                "flags": [flag for flag in flags if flag in kept], "flags_omitted": len(flags) - len(kept),
                "hardening": security,
                "actions": len(actions), "complete": not result.get("gaps") and not shortened and bool(native),
                **({} if native else {"native_options": NOT_RECORDED})}


# ------------------------------------------------------------------------------------------------
# Source-text helpers (used by the model-facing view; pure functions of already-verified text)


def function_extent(lines: Sequence[str], start_line: int, path: str, *, max_lines: int = MAX_FUNCTION_LINES
                    ) -> tuple[int, int, bool]:
    """(first, last, truncated) 1-based lines of the definition whose name is on ``start_line``.

    Delegates to the per-language text rules of ``review.slicing.spans`` (brace, indentation and ``def``/``end``
    rules for every catalog language): brace languages run from the body ``{`` to its matching ``}`` ignoring
    braces in that language's literals and comments, and a header that ends before a body is a one-line
    declaration. A suffix without a rule gets a 40-line display window.
    """
    return text_extent(lines, start_line, path, max_lines=max_lines)


_TYPE_KEYWORD = re.compile(r"\b(?:struct|class|union|enum)\s+([A-Za-z_]\w*)")
_PARAMETER_TYPE = re.compile(r"(?:^|[(,]\s*)(?:const\s+|volatile\s+|unsigned\s+)*([A-Za-z_][\w:]*)\s*[&*\s]\s*[A-Za-z_]\w*\s*(?=[,)])")
_BUILTIN_TYPES = frozenset({
    "void", "int", "char", "short", "long", "float", "double", "bool", "signed", "unsigned", "size_t", "ssize_t",
    "uint8_t", "uint16_t", "uint32_t", "uint64_t", "int8_t", "int16_t", "int32_t", "int64_t", "auto", "const",
    "std::string", "string", "wchar_t", "uintptr_t", "intptr_t", "ptrdiff_t", "off_t", "FILE", "va_list", "self",
    "str", "bytes", "dict", "list", "object", "String", "Object", "Integer"})


def type_names(lines: Sequence[str], first: int, last: int, *, limit: int | None = 8) -> list[str]:
    """Candidate user type names mentioned in a function's signature and body, in order of appearance.

    Heuristic and deterministic: ``struct|class|union|enum NAME`` mentions, and the type tokens of the
    declared parameters of the signature. A name is only a candidate; the view looks each one up in the
    accepted index and records a gap for every name it cannot locate.
    """
    text = "\n".join(lines[first - 1:last])
    signature = "\n".join(lines[first - 1:min(last, first + 3)]).split("{", 1)[0]
    found: list[str] = []
    for match in sorted([*_TYPE_KEYWORD.finditer(text), *_PARAMETER_TYPE.finditer(signature)],
                        key=lambda item: item.start()):
        name = match.group(1).split("::")[-1]
        if name and name not in _BUILTIN_TYPES and name not in found and not name.startswith("_"):
            found.append(name)
    return found[:limit]


def dedupe(items: Iterable[str]) -> list[str]:
    return list(dict.fromkeys(items))


__all__ = ["BUILD_RULE", "BuildContext", "MAX_FUNCTION_LINES", "NEIGHBORHOOD_RULE", "NeighborhoodRow", "SECTIONS",
           "dedupe", "empty_record", "function_extent", "type_names"]
