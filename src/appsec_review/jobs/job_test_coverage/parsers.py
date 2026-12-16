"""Bounded, non-executing parsers for common test-coverage exchange formats."""

from __future__ import annotations

from dataclasses import dataclass, field
import json
import math
from pathlib import PurePosixPath
import re
from typing import Any, Mapping
import xml.etree.ElementTree as ET
from xml.parsers import expat


@dataclass(frozen=True, slots=True)
class CoverageTotals:
    lines_total: int = 0
    lines_covered: int = 0
    branches_total: int = 0
    branches_covered: int = 0
    functions_total: int = 0
    functions_covered: int = 0

    def __post_init__(self) -> None:
        values = (self.lines_total, self.lines_covered, self.branches_total,
                  self.branches_covered, self.functions_total, self.functions_covered)
        if any(value < 0 for value in values):
            raise ValueError("coverage counts cannot be negative")
        if (self.lines_covered > self.lines_total or self.branches_covered > self.branches_total or
                self.functions_covered > self.functions_total):
            raise ValueError("covered count exceeds total count")

    def as_dict(self) -> dict[str, int | float | None]:
        value: dict[str, int | float | None] = {
            "lines_total": self.lines_total, "lines_covered": self.lines_covered,
            "branches_total": self.branches_total, "branches_covered": self.branches_covered,
            "functions_total": self.functions_total, "functions_covered": self.functions_covered,
        }
        for name in ("lines", "branches", "functions"):
            total, covered = getattr(self, f"{name}_total"), getattr(self, f"{name}_covered")
            value[f"{name}_rate"] = round(covered / total, 8) if total else None
        return value

    def __add__(self, other: "CoverageTotals") -> "CoverageTotals":
        return CoverageTotals(*(a + b for a, b in zip(
            (self.lines_total, self.lines_covered, self.branches_total,
             self.branches_covered, self.functions_total, self.functions_covered),
            (other.lines_total, other.lines_covered, other.branches_total,
             other.branches_covered, other.functions_total, other.functions_covered), strict=True)))


@dataclass(frozen=True, slots=True)
class CoverageFile:
    source_path: str
    totals: CoverageTotals
    _merge_state: Any = field(default=None, repr=False, compare=False)


@dataclass(frozen=True, slots=True)
class CoverageDocument:
    format: str
    files: tuple[CoverageFile, ...]
    gaps: tuple[str, ...] = ()


def _canonical_source_path(raw: str, label: str = "Coverage") -> str:
    cleaned = raw.strip().replace("\\", "/")
    if not cleaned:
        raise ValueError(f"{label} has an empty source path")
    scheme = ""
    rest = cleaned
    if rest.startswith("file://"):
        scheme = "file://"
        rest = rest[7:]
    leading_slash = "/" if rest.startswith("/") else ""
    stripped = rest.lstrip("/")
    normalized = PurePosixPath(stripped).as_posix() if stripped else ""
    if normalized in {"", "."} and not leading_slash:
        raise ValueError(f"{label} has an empty source path")
    result = f"{scheme}{leading_slash}{'' if normalized == '.' else normalized}"
    if result in {"", "/", "file://", "file:///"}:
        raise ValueError(f"{label} has an empty source path")
    return result


def _checked_int(value: Any, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, (str, int, float)):
        raise ValueError(f"{label} is not an integer")
    if isinstance(value, float) and (not math.isfinite(value) or not value.is_integer()):
        raise ValueError(f"{label} is not an integer")
    try:
        result = int(value)
    except (TypeError, ValueError, OverflowError) as exc:
        raise ValueError(f"{label} is not an integer") from exc
    if result < 0:
        raise ValueError(f"{label} cannot be negative")
    return result


@dataclass
class _LcovSource:
    lines: dict[int, int] = field(default_factory=dict)
    branches: set[tuple[int, str, str]] = field(default_factory=set)
    covered_branches: set[tuple[int, str, str]] = field(default_factory=set)
    functions: dict[str, int] = field(default_factory=dict)
    function_declarations: set[tuple[int, str]] = field(default_factory=set)

    def merge(self, other: "_LcovSource") -> "_LcovSource":
        merged = _LcovSource(
            lines=dict(self.lines),
            branches=set(self.branches) | other.branches,
            covered_branches=set(self.covered_branches) | other.covered_branches,
            functions=dict(self.functions),
            function_declarations=set(self.function_declarations) | other.function_declarations,
        )
        for line, hits in other.lines.items():
            merged.lines[line] = merged.lines.get(line, 0) + hits
        for fn, hits in other.functions.items():
            merged.functions[fn] = merged.functions.get(fn, 0) + hits
        return merged

    def totals(self) -> CoverageTotals:
        functions = dict(self.functions)
        for start, declaration in sorted(self.function_declarations):
            name = declaration
            # Exact FNDA names disambiguate legacy comma-bearing names, including numeric
            # prefixes. Otherwise LCOV 2.0's optional end line precedes the remaining name.
            end, separator, remainder = declaration.partition(",")
            if (declaration not in self.functions and separator and re.fullmatch(
                    r"[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?", end.strip())):
                last = _checked_int(end, "LCOV function end line")
                if last < start:
                    raise ValueError("LCOV function end line precedes start line")
                if not remainder:
                    raise ValueError("LCOV function name is empty")
                name = remainder
            functions.setdefault(name, 0)
        return CoverageTotals(
            len(self.lines), sum(hit > 0 for hit in self.lines.values()),
            len(self.branches), len(self.covered_branches), len(functions),
            sum(hit > 0 for hit in functions.values()))


def _merge(files: list[CoverageFile]) -> tuple[CoverageFile, ...]:
    by_path: dict[str, CoverageFile] = {}
    for item in files:
        existing = by_path.get(item.source_path)
        if existing is not None:
            if (
                existing._merge_state is None
                or item._merge_state is None
                or type(existing._merge_state) is not type(item._merge_state)
            ):
                raise ValueError(f"overlapping source summaries cannot be unioned: {item.source_path}")
            merged_state = existing._merge_state.merge(item._merge_state)
            by_path[item.source_path] = CoverageFile(
                item.source_path, merged_state.totals(), _merge_state=merged_state
            )
        else:
            by_path[item.source_path] = item
    return tuple(by_path[path] for path in sorted(by_path))


def _lcov(data: bytes, max_rows: int) -> CoverageDocument:
    try:
        lines = data.decode("utf-8-sig", errors="strict").splitlines()
    except UnicodeError as exc:
        raise ValueError("LCOV is not valid UTF-8") from exc
    if len(lines) > max_rows:
        raise ValueError(f"LCOV row bound exceeded ({max_rows})")
    sources: dict[str, _LcovSource] = {}
    source: _LcovSource | None = None

    for number, raw in enumerate(lines, 1):
        if raw.startswith("SF:"):
            path = _canonical_source_path(raw[3:], f"LCOV row {number}")
            source = sources.setdefault(path, _LcovSource())
        elif raw.startswith("DA:"):
            if source is None:
                raise ValueError(f"LCOV row {number} precedes SF")
            values = raw[3:].split(",")
            if len(values) < 2:
                raise ValueError(f"LCOV row {number} is malformed")
            line = _checked_int(values[0], "LCOV line")
            source.lines[line] = source.lines.get(line, 0) + _checked_int(values[1], "LCOV hits")
        elif raw.startswith("BRDA:"):
            if source is None:
                raise ValueError(f"LCOV row {number} precedes SF")
            values = raw[5:].split(",")
            if len(values) != 4:
                raise ValueError(f"LCOV row {number} is malformed")
            key = (_checked_int(values[0], "LCOV branch line"), values[1], values[2])
            source.branches.add(key)
            if values[3] != "-" and _checked_int(values[3], "LCOV branch hits") > 0:
                source.covered_branches.add(key)
        elif raw.startswith("FN:"):
            if source is None:
                raise ValueError(f"LCOV row {number} precedes SF")
            values = raw[3:].split(",", 1)
            if len(values) != 2 or not values[1]:
                raise ValueError(f"LCOV row {number} is malformed")
            start = _checked_int(values[0], "LCOV function line")
            source.function_declarations.add((start, values[1]))
        elif raw.startswith("FNDA:"):
            if source is None:
                raise ValueError(f"LCOV row {number} precedes SF")
            values = raw[5:].split(",", 1)
            if len(values) != 2 or not values[1]:
                raise ValueError(f"LCOV row {number} is malformed")
            source.functions[values[1]] = (
                source.functions.get(values[1], 0) + _checked_int(values[0], "LCOV function hits")
            )
        elif raw == "end_of_record":
            source = None
    if not sources:
        raise ValueError("LCOV contains no source records")
    return CoverageDocument(
        "lcov",
        tuple(
            CoverageFile(path, sources[path].totals(), _merge_state=sources[path])
            for path in sorted(sources)
        ),
    )


def _xml_root(data: bytes, max_rows: int, *, allow_jacoco_doctype: bool = False) -> ET.Element:
    guard = expat.ParserCreate()
    count = 0
    declaration: tuple[int, int] | None = None

    def element(_name: str, _attributes: Mapping[str, str]) -> None:
        nonlocal count
        count += 1
        if count > max_rows:
            raise ValueError(f"coverage XML node bound exceeded ({max_rows})")

    def reject_declaration(*_args: Any) -> None:
        raise ValueError("coverage XML declarations are not allowed")

    def doctype(name: str, system: str | None, public: str | None, internal: int) -> None:
        nonlocal declaration
        if not (allow_jacoco_doctype and name == "report" and not internal
                and public == "-//JACOCO//DTD Report 1.1//EN" and system == "report.dtd"):
            reject_declaration()
        # With no internal subset, Expat reports the closing '>' byte offset. Only the
        # validated declaration is removed from the tree input, retaining its byte encoding.
        end = guard.CurrentByteIndex
        openings = []
        for encoding in ("ascii", "utf-16-le", "utf-16-be"):
            token = "<!DOCTYPE".encode(encoding)
            closing = ">".encode(encoding)
            start = data.rfind(token, 0, end)
            if start >= 0 and data[end:end + len(closing)] == closing:
                openings.append((start, len(closing)))
        if not openings:
            raise ValueError("coverage XML declaration encoding is unsupported")
        start, width = max(openings)
        declaration = (start, end + width)

    # Inspect actual declarations in the declared encoding before building a tree. The one
    # allowed external identifier is inert metadata: neither parser resolves external DTDs.
    guard.SetParamEntityParsing(expat.XML_PARAM_ENTITY_PARSING_NEVER)
    guard.StartElementHandler = element
    guard.StartDoctypeDeclHandler = doctype
    guard.EntityDeclHandler = reject_declaration
    guard.ExternalEntityRefHandler = reject_declaration
    guard.SkippedEntityHandler = reject_declaration
    try:
        guard.Parse(data, True)
        # An unprocessed external DTD lets Expat silently omit unknown attribute entities.
        # Without that header the tree parser rejects them; the evidence buffer stays intact.
        tree_data = data if declaration is None else data[:declaration[0]] + data[declaration[1]:]
        return ET.fromstring(tree_data)
    except (expat.ExpatError, ET.ParseError) as exc:
        raise ValueError("coverage XML is malformed") from exc


_CONDITION = re.compile(r"\((\d+)\s*/\s*(\d+)\)")


def _merge_cobertura_branch(
    classes: dict[str | None, tuple[int, int]],
    class_name: str | None,
    counts: tuple[int, int],
) -> None:
    if classes and (class_name is None or None in classes):
        raise ValueError("overlapping Cobertura branch summaries lack class identity")
    previous = classes.get(class_name)
    if previous is not None:
        # Only the same class/line can overlap. Fractions cannot identify a union of
        # two partial observations; equal denominators alone never identify branches.
        total, covered = counts
        old_total, old_covered = previous
        if total != old_total or (0 < covered < total and 0 < old_covered < total):
            raise ValueError("overlapping Cobertura branch summaries cannot be unioned")
        counts = (total, max(covered, old_covered))
    classes[class_name] = counts


@dataclass
class _CoberturaSource:
    line_hits: dict[int, int] = field(default_factory=dict)
    branches: dict[int, dict[str | None, tuple[int, int]]] = field(default_factory=dict)
    methods: dict[tuple[str, str, str], bool] = field(default_factory=dict)

    def merge(self, other: "_CoberturaSource") -> "_CoberturaSource":
        merged = _CoberturaSource(
            line_hits=dict(self.line_hits),
            branches={num: dict(cls_map) for num, cls_map in self.branches.items()},
            methods=dict(self.methods),
        )
        for number, hits in other.line_hits.items():
            merged.line_hits[number] = merged.line_hits.get(number, 0) + hits
        for number, cls_map in other.branches.items():
            target = merged.branches.setdefault(number, {})
            for class_name, counts in cls_map.items():
                _merge_cobertura_branch(target, class_name, counts)
        for key, hit in other.methods.items():
            merged.methods[key] = merged.methods.get(key, False) or hit
        return merged

    def totals(self) -> CoverageTotals:
        return CoverageTotals(
            len(self.line_hits),
            sum(value > 0 for value in self.line_hits.values()),
            sum(total for classes in self.branches.values() for total, _ in classes.values()),
            sum(covered for classes in self.branches.values() for _, covered in classes.values()),
            len(self.methods),
            sum(self.methods.values()),
        )


def _cobertura(data: bytes, max_rows: int) -> CoverageDocument:
    root = _xml_root(data, max_rows)
    if root.tag.rsplit("}", 1)[-1] != "coverage":
        raise ValueError("Cobertura root element is not coverage")
    sources: dict[str, _CoberturaSource] = {}
    for class_index, cls in enumerate(root.iter()):
        if cls.tag.rsplit("}", 1)[-1] != "class" or not cls.get("filename"):
            continue
        path = _canonical_source_path(str(cls.get("filename")), "Cobertura class")
        source = sources.setdefault(path, _CoberturaSource())
        # A class lists each line once under <lines> and again under its <method>; branch counts
        # are kept per line, like hits, so a line reported twice within a class is counted once.
        class_line_hits: dict[int, int] = {}
        line_branches: dict[int, tuple[int, int]] = {}
        for method_index, child in enumerate(cls.iter()):
            name = child.tag.rsplit("}", 1)[-1]
            if name == "line" and child.get("number") is not None:
                number = _checked_int(child.get("number"), "Cobertura line")
                class_line_hits[number] = max(
                    class_line_hits.get(number, 0),
                    _checked_int(child.get("hits", "0"), "Cobertura hits"),
                )
                if child.get("branch") == "true":
                    match = _CONDITION.search(child.get("condition-coverage", ""))
                    if not match:
                        raise ValueError("Cobertura branch condition-coverage is missing or malformed")
                    covered = _checked_int(match.group(1), "Cobertura covered branches")
                    total = _checked_int(match.group(2), "Cobertura branches")
                    if total == 0 or covered > total:
                        raise ValueError("Cobertura branch counts are invalid")
                    previous = line_branches.get(number)
                    if previous is not None and previous != (total, covered):
                        raise ValueError("overlapping Cobertura branch annotations disagree")
                    line_branches[number] = (total, covered)
            elif name == "method":
                key = (str(cls.get("name", f"@class-{class_index}")),
                       str(child.get("name", f"@method-{method_index}")),
                       str(child.get("signature", "")))
                method_hits = [_checked_int(line.get("hits", "0"), "Cobertura method hits")
                               for line in child.iter() if line.tag.rsplit("}", 1)[-1] == "line"]
                source.methods[key] = source.methods.get(key, False) or any(method_hits)
        for number, hits in class_line_hits.items():
            source.line_hits[number] = source.line_hits.get(number, 0) + hits
        class_name = cls.get("name")
        if class_name is not None and not class_name.strip():
            class_name = None
        for number, counts in line_branches.items():
            classes = source.branches.setdefault(number, {})
            _merge_cobertura_branch(classes, class_name, counts)
    if not sources:
        raise ValueError("Cobertura contains no class source records")
    return CoverageDocument(
        "cobertura",
        tuple(
            CoverageFile(path, sources[path].totals(), _merge_state=sources[path])
            for path in sorted(sources)
        ),
    )


def _counter_entry(element: ET.Element, kind: str) -> tuple[int, int] | None:
    rows = [item for item in element if item.tag.rsplit("}", 1)[-1] == "counter" and item.get("type") == kind]
    if not rows:
        return None
    if len(rows) > 1:
        raise ValueError(f"duplicate JaCoCo {kind} counter")
    row = rows[0]
    missed = _checked_int(row.get("missed", "0"), f"JaCoCo {kind} missed")
    covered = _checked_int(row.get("covered", "0"), f"JaCoCo {kind} covered")
    return missed + covered, covered


def _counter(element: ET.Element, kind: str) -> tuple[int, int]:
    return _counter_entry(element, kind) or (0, 0)


@dataclass
class _JacocoLineSource:
    line_hits: dict[int, int] = field(default_factory=dict)
    branches: dict[int, tuple[int, int]] = field(default_factory=dict)
    branch_counter_fallback: tuple[int, int] | None = None
    methods: dict[tuple[str, str, str, str], bool] = field(default_factory=dict)
    method_counter_fallback: tuple[int, int] | None = None

    def merge(self, other: "_JacocoLineSource") -> "_JacocoLineSource":
        if (
            self.branch_counter_fallback is not None
            or other.branch_counter_fallback is not None
            or self.method_counter_fallback is not None
            or other.method_counter_fallback is not None
        ):
            raise ValueError("overlapping source summaries cannot be unioned")
        merged = _JacocoLineSource(
            line_hits=dict(self.line_hits),
            branches=dict(self.branches),
            methods=dict(self.methods),
        )
        for nr, hits in other.line_hits.items():
            merged.line_hits[nr] = merged.line_hits.get(nr, 0) + hits
        for nr, (total, covered) in other.branches.items():
            previous = merged.branches.get(nr)
            if previous is not None:
                old_total, old_covered = previous
                if total != old_total or (0 < covered < total and 0 < old_covered < total):
                    raise ValueError("overlapping JaCoCo branch summaries cannot be unioned")
                covered = max(covered, old_covered)
            merged.branches[nr] = (total, covered)
        for key, hit in other.methods.items():
            merged.methods[key] = merged.methods.get(key, False) or hit
        return merged

    def totals(self) -> CoverageTotals:
        if self.branch_counter_fallback is not None:
            branches_total, branches_covered = self.branch_counter_fallback
        else:
            branches_total = sum(total for total, _ in self.branches.values())
            branches_covered = sum(covered for _, covered in self.branches.values())
        if self.method_counter_fallback is not None:
            functions_total, functions_covered = self.method_counter_fallback
        else:
            functions_total = len(self.methods)
            functions_covered = sum(self.methods.values())
        return CoverageTotals(
            len(self.line_hits),
            sum(hits > 0 for hits in self.line_hits.values()),
            branches_total,
            branches_covered,
            functions_total,
            functions_covered,
        )


def _jacoco(data: bytes, max_rows: int) -> CoverageDocument:
    root = _xml_root(data, max_rows, allow_jacoco_doctype=True)
    if root.tag.rsplit("}", 1)[-1] != "report":
        raise ValueError("JaCoCo root element is not report")
    files: list[CoverageFile] = []
    for package in root.iter():
        if package.tag.rsplit("}", 1)[-1] != "package":
            continue
        prefix = str(package.get("name", "")).strip("/")
        methods_by_source: dict[str, tuple[int, int]] = {}
        method_identities_by_source: dict[str, dict[tuple[str, str, str, str], bool] | None] = {}
        for cls in package:
            if cls.tag.rsplit("}", 1)[-1] != "class" or not cls.get("sourcefilename"):
                continue
            src_name = str(cls.get("sourcefilename"))
            cls_name = str(cls.get("name", ""))
            total, covered = _counter(cls, "METHOD")
            old = methods_by_source.get(src_name, (0, 0))
            methods_by_source[src_name] = (old[0] + total, old[1] + covered)
            method_nodes = [m for m in cls if m.tag.rsplit("}", 1)[-1] == "method"]
            if method_nodes and cls_name:
                if src_name not in method_identities_by_source:
                    method_identities_by_source[src_name] = {}
                ident_map = method_identities_by_source[src_name]
                if ident_map is not None:
                    for m_node in method_nodes:
                        m_total, m_cov = _counter(m_node, "METHOD")
                        m_key = (
                            cls_name,
                            str(m_node.get("name", "")),
                            str(m_node.get("desc", "")),
                            str(m_node.get("line", "")),
                        )
                        if m_total > 0:
                            ident_map[m_key] = ident_map.get(m_key, False) or (m_cov > 0)
            else:
                if total > 0:
                    method_identities_by_source[src_name] = None
        for source in package:
            if source.tag.rsplit("}", 1)[-1] != "sourcefile" or not source.get("name"):
                continue
            src_name = str(source.get("name"))
            raw_path = f"{prefix}/{src_name}" if prefix else src_name
            path = _canonical_source_path(raw_path, "JaCoCo sourcefile")
            line_nodes = [item for item in source if item.tag.rsplit("}", 1)[-1] == "line"]
            line_counter = _counter_entry(source, "LINE")
            branch_counter = _counter_entry(source, "BRANCH")
            functions, covered_functions = methods_by_source.get(src_name, (0, 0))
            if line_nodes:
                j_state = _JacocoLineSource()
                for item in line_nodes:
                    if item.get("nr") is None:
                        raise ValueError("JaCoCo line is missing nr")
                    nr = _checked_int(item.get("nr"), "JaCoCo line")
                    _checked_int(item.get("mi", "0"), "JaCoCo missed instructions")
                    ci = _checked_int(item.get("ci", "0"), "JaCoCo covered instructions")
                    mb = _checked_int(item.get("mb", "0"), "JaCoCo missed branches")
                    cb = _checked_int(item.get("cb", "0"), "JaCoCo covered branches")
                    j_state.line_hits[nr] = j_state.line_hits.get(nr, 0) + ci
                    if mb + cb > 0:
                        total_b, cov_b = mb + cb, cb
                        prev_b = j_state.branches.get(nr)
                        if prev_b is not None:
                            old_total, old_cov = prev_b
                            if total_b != old_total or (0 < cov_b < total_b and 0 < old_cov < old_total):
                                raise ValueError("overlapping JaCoCo branch summaries cannot be unioned")
                            cov_b = max(cov_b, old_cov)
                        j_state.branches[nr] = (total_b, cov_b)
                if line_counter is not None and line_counter[0] not in {len(line_nodes), len(j_state.line_hits)}:
                    raise ValueError("JaCoCo LINE counter disagrees with line records")
                if not j_state.branches and branch_counter is not None and branch_counter[0] > 0:
                    j_state.branch_counter_fallback = branch_counter
                ident_map = method_identities_by_source.get(src_name, {})
                if ident_map is not None:
                    j_state.methods = dict(ident_map)
                elif functions > 0:
                    j_state.method_counter_fallback = (functions, covered_functions)
                files.append(CoverageFile(path, j_state.totals(), _merge_state=j_state))
            else:
                lines, covered_lines = line_counter or (0, 0)
                branches, covered_branches = branch_counter or (0, 0)
                files.append(CoverageFile(path, CoverageTotals(
                    lines, covered_lines, branches, covered_branches, functions, covered_functions)))
    if not files:
        raise ValueError("JaCoCo contains no sourcefile records")
    return CoverageDocument("jacoco", _merge(files))


def _summary_counts(summary: Mapping[str, Any], name: str) -> tuple[int, int]:
    value = summary.get(name, {})
    if not isinstance(value, Mapping):
        raise ValueError(f"LLVM {name} summary is invalid")
    return _checked_int(value.get("count", 0), f"LLVM {name} count"), _checked_int(
        value.get("covered", 0), f"LLVM {name} covered")


def _llvm_from_root(root: Any, max_rows: int) -> CoverageDocument:
    if max_rows < 1:
        raise ValueError("coverage row bound must be positive")
    if not isinstance(root, Mapping) or not isinstance(root.get("data"), list):
        raise ValueError("LLVM coverage JSON has no data array")
    files: list[CoverageFile] = []
    for export in root["data"]:
        if not isinstance(export, Mapping) or not isinstance(export.get("files"), list):
            raise ValueError("LLVM coverage data row has no files array")
        for item in export["files"]:
            if len(files) >= max_rows:
                raise ValueError(f"LLVM file row bound exceeded ({max_rows})")
            if not isinstance(item, Mapping) or not isinstance(item.get("filename"), str):
                raise ValueError("LLVM coverage file row is invalid")
            path = _canonical_source_path(item["filename"], "LLVM file")
            summary = item.get("summary")
            if not isinstance(summary, Mapping):
                raise ValueError("LLVM coverage file summary is invalid")
            lines, covered_lines = _summary_counts(summary, "lines")
            branches, covered_branches = _summary_counts(summary, "branches")
            functions, covered_functions = _summary_counts(summary, "functions")
            files.append(CoverageFile(path, CoverageTotals(
                lines, covered_lines, branches, covered_branches, functions, covered_functions)))
    if not files:
        raise ValueError("LLVM coverage JSON contains no source records")
    return CoverageDocument("llvm", _merge(files))


def _llvm(data: bytes, max_rows: int) -> CoverageDocument:
    try:
        root = json.loads(data.decode("utf-8-sig", errors="strict"))
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError("LLVM coverage JSON is malformed") from exc
    return _llvm_from_root(root, max_rows)


def parse_coverage(data: bytes, format_name: str, *, max_rows: int = 100_000) -> CoverageDocument:
    """Parse one already-bounded artifact. The caller owns byte and file-count bounds."""
    if max_rows < 1:
        raise ValueError("coverage row bound must be positive")
    parser = {"lcov": _lcov, "cobertura": _cobertura, "jacoco": _jacoco, "llvm": _llvm}.get(format_name)
    if parser is None:
        raise ValueError(f"unsupported coverage format: {format_name}")
    return parser(data, max_rows)
