"""Counts of one library analysis, for the sealed summary and the monitoring pages."""
from __future__ import annotations

from collections import Counter
from collections.abc import Iterable, Mapping, Sequence

from .functions import FIX_COMMIT, FUNCTION
from .inputs import RunFacts
from .inventory import Copy
from .linkage import CONTAINS, LINKED, Instance
from .score import PRESENT, STATUSES


def _counts(values: Iterable[str]) -> dict[str, int]:
    return dict(sorted(Counter(values).items()))


def collect(instances: Sequence[Instance], copies: Sequence[Copy], libraries: Sequence[Mapping], harvested: Mapping, rows: Sequence[Mapping],
            traces: Mapping[str, Mapping], graphs: Mapping[str, Mapping], source: Mapping, scanner: Sequence[Mapping], facts: RunFacts,
            declared: Mapping[str, int]) -> dict:
    linked = [item for item in instances if item.linkage in LINKED]
    total: Counter[str] = Counter()
    for item in graphs.values():
        total.update({name: value for name, value in item.items() if isinstance(value, int) and name not in ("milliseconds", "peak_rss_bytes")})
    in_binary = [row["function_in_binary"] for row in rows if row["function_in_binary"]]
    sides = [(side, trace[side]) for trace in traces.values() for side in ("binary", "source") if trace[side]]
    agreement = _counts(path["agreement"] for side, trace in sides if side == "binary" for path in trace["paths"] if "agreement" in path)
    answered = sum(row["status"] != PRESENT for row in rows)
    return {
        "libraries": {"found": len(libraries), "by_source": _counts(source for item in libraries for source in item["found_by"]),
                      "compiled_copies": sum(copy.compiled > 0 for copy in copies), "copies_not_in_target": sum(copy.in_target is False for copy in copies)},
        "versions": _counts(item.version_state for item in linked),
        "linkage": _counts(item.linkage for item in instances if item.binary),
        "cves": {"distinct": len({row["cve_id"] for row in rows}), "rows": len(rows),
                 "with_known_function": sum(row["vulnerable"]["level"] == FUNCTION for row in rows),
                 "without_known_function": sum(row["vulnerable"]["level"] != FUNCTION for row in rows),
                 "by_detail": _counts(row["vulnerable"]["level"] for row in rows),
                 "undecided_range": sum(len(item["undecided"]) for item in harvested.values()),
                 "already_fixed_in_version": sum(len(item["fixed"]) for item in harvested.values()),
                 "reported_by_scanner_only": len({row["cve_id"] for row in scanner})},
        "fix_commits": _counts({(row["library"], row["cve_id"]): row["vulnerable"]["fix"]["state"] for row in rows}.values()),
        "rows_with_functions_from_fix_only": sum(any(item.get("basis") == FIX_COMMIT for item in row["vulnerable"]["functions"]) for row in rows),
        "input_functions": {"known": len(facts.entries), **{f"declared_{name}": value for name, value in declared.items()}},
        "vulnerable_functions": _counts(where for found in in_binary for where in found.values()),
        "binaries": {"found": len(facts.binaries), "came_with_the_source": facts.prebuilt, "analysed": len(graphs), "with_pdb": sum(binary.pdb is not None for binary in facts.binaries),
                     "holding_a_library": len({item.binary for item in instances if item.linkage in CONTAINS}),
                     **{name: total[name] for name in ("functions", "functions_named", "functions_disassembled", "inlined_calls",
                                                       "calls_resolved", "indirect_calls_unresolved", "functions_folded")}},
        "source": {name: source.get(name, 0) for name in ("files", "functions", "tables", "code_graph_edges", "files_too_large",
                                                         "calls_with_too_many_candidates", "calls_to_undefined_names")},
        "paths": {"traces": len(traces), "traces_with_product_caller": sum(any(trace[side] and trace[side]["first_caller_count"]
                                                                              for side in ("binary", "source")) for trace in traces.values()),
                  "found_in_binary": sum(trace["paths_found"] for side, trace in sides if side == "binary"),
                  "found_in_source": sum(trace["paths_found"] for side, trace in sides if side == "source"),
                  "written": sum(len(trace["paths"]) for _side, trace in sides),
                  "not_written_over_limit": sum(trace["paths_not_written"] for _side, trace in sides),
                  "compared": agreement,
                  "ending_without_known_caller": sum(trace["ends_without_caller"] for _side, trace in sides)},
        "statuses": {name: sum(row["status"] == name for row in rows) for name in STATUSES},
        "unknown_reasons": _counts(row["unknown_because"] for row in rows if row["status"] == PRESENT),
        "function_unknown_reasons": _counts(row["function_unknown_because"] for row in rows if "function_unknown_because" in row),
        "answered_by_program_store": sum((row.get("program_answer") or {}).get("result") == "reachable" for row in rows),
        "confidence": _counts(row["confidence"] for row in rows),
        "answered_share": round(answered / len(rows), 4) if rows else None,
        "gaps": _counts(item.name for item in facts.gaps),
        "bytes_read_from_run": facts.bytes_read,
    }
