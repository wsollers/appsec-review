"""Which accepted source files a recorded C or C++ build compiled, read as a header, or left out."""
from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import PurePosixPath
from typing import Any

COMPILED, NOT_COMPILED, UNKNOWN = "compiled", "not_compiled", "unknown"
HEADER_SUFFIXES = frozenset({".h", ".hh", ".hpp", ".hxx", ".h++", ".inc", ".inl", ".ipp", ".tcc", ".tpp"})


@dataclass(frozen=True, slots=True)
class BuildFiles:
    """The files each build scope with a complete list read, and the files known to be in no build.

    A file in neither set is ``unknown``: no scope planned it, or a scope that did has no complete list.
    """

    read_by_scope: Mapping[str, frozenset[str]] = field(default_factory=dict)
    not_compiled: frozenset[str] = frozenset()

    def membership(self, path: str) -> str:
        if any(path in files for files in self.read_by_scope.values()):
            return COMPILED
        return NOT_COMPILED if path in self.not_compiled else UNKNOWN

    def scopes_reading(self, paths: Iterable[str]) -> frozenset[str]:
        """The scopes whose builds compile one of these files, or read one if none of them is compiled."""
        wanted = frozenset(paths)
        sources = frozenset(path for path in wanted if not is_header(path))
        for candidates in (sources, wanted):
            found = frozenset(scope for scope, files in self.read_by_scope.items() if not files.isdisjoint(candidates))
            if found:
                return found
        return frozenset()


def is_header(path: str) -> bool:
    return PurePosixPath(path).suffix.lower() in HEADER_SUFFIXES


def name_uncompiled_citations(results: Sequence[Mapping[str, Any]],
                              evidence: Iterable[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """The results, each with a limitation naming the cited files that no recorded build compiled."""
    uncompiled = {record["reference"]["source_identity"]: record["reference"]["locator"].get("path")
                  for record in evidence if record.get("build_membership") == NOT_COMPILED}
    named = []
    for result in results:
        paths = sorted({str(uncompiled[identity]) for citation in result.get("evidence_used") or ()
                        if isinstance(citation, Mapping) and (identity := citation.get("source_identity")) in uncompiled})
        result = dict(result)
        if paths:
            more = f" and {len(paths) - 5} more" if len(paths) > 5 else ""
            result["limitations"] = [*(result.get("limitations") or ()),
                                     f"cites {len(paths)} source file(s) that no recorded build compiled: "
                                     f"{', '.join(paths[:5])}{more}; they may still be built elsewhere"]
        named.append(result)
    return named
