"""Virtual-address interval resolution and P-code / basic-block CFG summaries for binary evidence."""

from __future__ import annotations

import bisect
from collections.abc import Mapping, Sequence
import re
from typing import Any


_HEX_VA = re.compile(r"^0x([0-9a-fA-F]{1,16})$")
_PCODE_RAM_VARNODE = re.compile(
    r"^\(\s*(?:ram|code|default)\s*,\s*(0x[0-9a-fA-F]{1,16})\s*,\s*[0-9]+\s*\)$",
    re.IGNORECASE,
)

TRACKED_PCODE_OPS: tuple[str, ...] = (
    "CALL",
    "CALLIND",
    "CBRANCH",
    "BRANCH",
    "BRANCHIND",
    "RETURN",
    "COPY",
    "LOAD",
    "STORE",
)
_BLOCK_TERMINATORS = frozenset({"BRANCH", "CBRANCH", "BRANCHIND", "RETURN"})
MAX_CFG_BLOCKS = 64
MAX_CFG_EDGES = 128
MAX_INDIRECT_SITES = 64


def parse_va(value: Any) -> int | None:
    """Parse a 0x-prefixed virtual address or non-negative integer offset."""
    if type(value) is int and value >= 0:
        return value
    if isinstance(value, str):
        match = _HEX_VA.fullmatch(value.strip())
        if match is not None:
            return int(match.group(1), 16)
    return None


def canonical_va(value: Any) -> str | None:
    """Return canonical lowercase ``0x...`` virtual address string, or None."""
    parsed = parse_va(value)
    return f"0x{parsed:x}" if parsed is not None else None


def parse_pcode_target_va(op: Mapping[str, Any]) -> str | None:
    """Extract a direct program virtual address from a P-code CALL/BRANCH/CBRANCH op."""
    for key in ("target_va", "to", "callee_address", "target"):
        direct = canonical_va(op.get(key))
        if direct is not None:
            return direct
    inputs = op.get("inputs")
    if isinstance(inputs, Sequence) and not isinstance(inputs, (str, bytes)) and inputs:
        first = inputs[0]
        direct = canonical_va(first)
        if direct is not None:
            return direct
        if isinstance(first, str):
            match = _PCODE_RAM_VARNODE.fullmatch(first.strip())
            if match is not None:
                return canonical_va(match.group(1))
    return None


class FunctionIntervalIndex:
    """Sorted virtual-address interval table over ``[low_pc, high_pc)`` function bodies."""

    def __init__(
        self,
        function_rows: Sequence[Mapping[str, Any]],
        *,
        extra_symbol_rows: Sequence[Mapping[str, Any]] = (),
    ) -> None:
        self.exact_entries: dict[int, str] = {}
        raw_intervals: set[tuple[int, int, str]] = set()

        for row in (*function_rows, *extra_symbol_rows):
            if not isinstance(row, Mapping):
                continue
            raw_addr = row.get("address") or row.get("entry_va") or row.get("low_pc")
            if not isinstance(raw_addr, str):
                parsed_entry = parse_va(raw_addr)
                if parsed_entry is None:
                    continue
                canonical_entry = f"0x{parsed_entry:x}"
            else:
                parsed_entry = parse_va(raw_addr)
                if parsed_entry is None:
                    continue
                canonical_entry = raw_addr if _HEX_VA.fullmatch(raw_addr) and raw_addr == raw_addr.lower() else f"0x{parsed_entry:x}"

            self.exact_entries.setdefault(parsed_entry, canonical_entry)

            low_va = parse_va(row.get("low_pc"))
            if low_va is None:
                low_va = parse_va(row.get("entry_va"))
            if low_va is None:
                low_va = parsed_entry

            high_va: int | None = None
            raw_high = row.get("high_pc") if "high_pc" in row else row.get("end_address")
            if isinstance(raw_high, str):
                parsed_high = parse_va(raw_high)
                if parsed_high is not None and parsed_high > low_va:
                    high_va = parsed_high
            elif type(raw_high) is int and raw_high > 0:
                # DWARF DW_AT_high_pc integer form is either absolute (> low_pc) or size.
                high_va = raw_high if raw_high > low_va else low_va + raw_high

            if high_va is None:
                for size_key in ("size", "body_bytes", "byte_size"):
                    raw_size = row.get(size_key)
                    if type(raw_size) is int and raw_size > 0:
                        high_va = low_va + raw_size
                        break

            if high_va is not None and high_va > low_va:
                raw_intervals.add((low_va, high_va, canonical_entry))

            ranges = row.get("ranges") or row.get("va_ranges")
            if isinstance(ranges, Sequence) and not isinstance(ranges, (str, bytes)):
                for item in ranges:
                    r_low = r_high = None
                    if isinstance(item, Mapping):
                        r_low = parse_va(item.get("low_pc") if "low_pc" in item else item.get("start"))
                        r_high = parse_va(item.get("high_pc") if "high_pc" in item else item.get("end"))
                    elif isinstance(item, Sequence) and not isinstance(item, (str, bytes)) and len(item) == 2:
                        r_low = parse_va(item[0])
                        r_high = parse_va(item[1])
                    if r_low is not None and r_high is not None and r_high > r_low:
                        raw_intervals.add((r_low, r_high, canonical_entry))

        self._intervals: list[tuple[int, int, str]] = sorted(raw_intervals)
        self._starts: list[int] = [item[0] for item in self._intervals]
        prefix_max: list[int] = []
        running = -1
        for _low, high, _fn in self._intervals:
            if high > running:
                running = high
            prefix_max.append(running)
        self._prefix_max_high = prefix_max

    def resolve(self, target: Any) -> tuple[str | None, bool]:
        """Resolve ``target`` to ``(function_address, ambiguous)``."""
        va = parse_va(target)
        if va is None:
            return None, False
        exact = self.exact_entries.get(va)
        if exact is not None:
            return exact, False
        if not self._intervals:
            return None, False
        right = bisect.bisect_right(self._starts, va)
        matched: set[str] = set()
        idx = right - 1
        while idx >= 0 and self._prefix_max_high[idx] > va:
            low, high, fn_addr = self._intervals[idx]
            if low <= va < high:
                matched.add(fn_addr)
                if len(matched) > 1:
                    return None, True
            idx -= 1
        if len(matched) == 1:
            return next(iter(matched)), False
        return None, False


def _explicit_blocks_and_edges(
    function_row: Mapping[str, Any],
) -> tuple[list[dict[str, Any]], list[tuple[str, str, str]], list[Mapping[str, Any]]] | None:
    cfg_obj = function_row.get("cfg") if isinstance(function_row.get("cfg"), Mapping) else {}
    raw_blocks = (
        function_row.get("basic_blocks")
        if isinstance(function_row.get("basic_blocks"), Sequence)
        and not isinstance(function_row.get("basic_blocks"), (str, bytes))
        else cfg_obj.get("basic_blocks") or cfg_obj.get("blocks")
    )
    if not isinstance(raw_blocks, Sequence) or isinstance(raw_blocks, (str, bytes)):
        return None

    blocks: list[dict[str, Any]] = []
    edges: list[tuple[str, str, str]] = []
    nested_ops: list[Mapping[str, Any]] = []
    addr_to_block: dict[str, str] = {}

    for idx, raw_b in enumerate(raw_blocks):
        if not isinstance(raw_b, Mapping):
            continue
        start_addr = canonical_va(raw_b.get("start_address") or raw_b.get("start_va") or raw_b.get("start") or raw_b.get("address"))
        end_addr = canonical_va(raw_b.get("end_address") or raw_b.get("end_va") or raw_b.get("end")) or start_addr
        bid = str(raw_b.get("id") or raw_b.get("block_id") or start_addr or f"bb_{idx}")
        if start_addr is not None:
            addr_to_block.setdefault(start_addr, bid)
        b_ops = raw_b.get("pcode_ops") or raw_b.get("ops") or raw_b.get("operations")
        op_count = int(raw_b["op_count"]) if type(raw_b.get("op_count")) is int and raw_b["op_count"] >= 0 else 0
        if isinstance(b_ops, Sequence) and not isinstance(b_ops, (str, bytes)):
            valid_ops = [op for op in b_ops if isinstance(op, Mapping)]
            nested_ops.extend(valid_ops)
            if op_count == 0:
                op_count = len(valid_ops)
        blocks.append({
            "id": bid,
            "start_address": start_addr,
            "end_address": end_addr,
            "op_count": op_count,
            "_raw_successors": raw_b.get("successors") or raw_b.get("targets") or raw_b.get("out_edges") or (),
        })

    known_ids = {b["id"] for b in blocks}

    def _norm_block_ref(ref: Any) -> str | None:
        if isinstance(ref, str) and ref in known_ids:
            return ref
        norm_va = canonical_va(ref)
        if norm_va is not None and norm_va in addr_to_block:
            return addr_to_block[norm_va]
        if isinstance(ref, str) and ref.strip():
            return ref.strip()
        return None

    for b in blocks:
        succs = b.pop("_raw_successors", ())
        out_targets: list[str] = []
        if isinstance(succs, Sequence) and not isinstance(succs, (str, bytes)):
            for succ in succs:
                if isinstance(succ, Mapping):
                    target_id = _norm_block_ref(succ.get("to") or succ.get("target") or succ.get("id"))
                    edge_kind = str(succ.get("kind") or "flow")
                else:
                    target_id = _norm_block_ref(succ)
                    edge_kind = "flow"
                if target_id is not None:
                    out_targets.append(target_id)
                    edges.append((b["id"], target_id, edge_kind))
        b["successors"] = list(dict.fromkeys(out_targets))[:16]

    raw_edges = cfg_obj.get("edges") or function_row.get("cfg_edges")
    if isinstance(raw_edges, Sequence) and not isinstance(raw_edges, (str, bytes)):
        by_id = {b["id"]: b for b in blocks}
        for raw_e in raw_edges:
            src_id = dst_id = None
            edge_kind = "flow"
            if isinstance(raw_e, Mapping):
                src_id = _norm_block_ref(raw_e.get("from") or raw_e.get("source"))
                dst_id = _norm_block_ref(raw_e.get("to") or raw_e.get("target"))
                edge_kind = str(raw_e.get("kind") or "flow")
            elif isinstance(raw_e, Sequence) and not isinstance(raw_e, (str, bytes)) and len(raw_e) >= 2:
                src_id = _norm_block_ref(raw_e[0])
                dst_id = _norm_block_ref(raw_e[1])
            if src_id is not None and dst_id is not None:
                edges.append((src_id, dst_id, edge_kind))
                if src_id in by_id and dst_id not in by_id[src_id]["successors"] and len(by_id[src_id]["successors"]) < 16:
                    by_id[src_id]["successors"].append(dst_id)

    return blocks, edges, nested_ops


def _pcode_blocks_and_edges(
    ops: Sequence[Mapping[str, Any]],
) -> tuple[list[dict[str, Any]], list[tuple[str, str, str]]]:
    if not ops:
        return [], []

    first_op_for_va: dict[str, int] = {}
    op_vas: list[str | None] = []
    for idx, op in enumerate(ops):
        va = canonical_va(op.get("address"))
        op_vas.append(va)
        if va is not None:
            first_op_for_va.setdefault(va, idx)

    leaders: set[int] = {0}
    branch_targets: dict[int, str] = {}
    for idx, op in enumerate(ops):
        mnemonic = str(op.get("mnemonic") or "").upper()
        if mnemonic in {"BRANCH", "CBRANCH"}:
            target_va = parse_pcode_target_va(op)
            if target_va is not None and target_va in first_op_for_va:
                target_idx = first_op_for_va[target_va]
                leaders.add(target_idx)
                branch_targets[idx] = target_va
        if mnemonic in _BLOCK_TERMINATORS and idx + 1 < len(ops):
            leaders.add(idx + 1)

    sorted_leaders = sorted(leaders)
    leader_to_block_idx = {leader: b_idx for b_idx, leader in enumerate(sorted_leaders)}
    blocks: list[dict[str, Any]] = []
    raw_spans: list[tuple[int, int]] = []

    for b_idx, start_idx in enumerate(sorted_leaders):
        end_idx = sorted_leaders[b_idx + 1] if b_idx + 1 < len(sorted_leaders) else len(ops)
        raw_spans.append((start_idx, end_idx))
        span_vas = [op_vas[i] for i in range(start_idx, end_idx) if op_vas[i] is not None]
        start_va = span_vas[0] if span_vas else None
        end_va = span_vas[-1] if span_vas else start_va
        blocks.append({
            "id": f"bb_{b_idx}",
            "start_address": start_va,
            "end_address": end_va,
            "op_count": end_idx - start_idx,
            "successors": [],
        })

    edges: list[tuple[str, str, str]] = []
    for b_idx, (_start_idx, end_idx) in enumerate(raw_spans):
        src_id = blocks[b_idx]["id"]
        last_idx = end_idx - 1
        last_mnemonic = str(ops[last_idx].get("mnemonic") or "").upper()
        succs: list[str] = []

        if last_mnemonic == "BRANCH":
            t_va = branch_targets.get(last_idx)
            if t_va is not None:
                dst_id = blocks[leader_to_block_idx[first_op_for_va[t_va]]]["id"]
                succs.append(dst_id)
                edges.append((src_id, dst_id, "branch"))
        elif last_mnemonic == "CBRANCH":
            t_va = branch_targets.get(last_idx)
            if t_va is not None:
                dst_id = blocks[leader_to_block_idx[first_op_for_va[t_va]]]["id"]
                succs.append(dst_id)
                edges.append((src_id, dst_id, "true"))
            if b_idx + 1 < len(blocks):
                fall_id = blocks[b_idx + 1]["id"]
                if fall_id not in succs:
                    succs.append(fall_id)
                edges.append((src_id, fall_id, "fallthrough"))
        elif last_mnemonic in {"RETURN", "BRANCHIND"}:
            pass
        elif b_idx + 1 < len(blocks):
            fall_id = blocks[b_idx + 1]["id"]
            succs.append(fall_id)
            edges.append((src_id, fall_id, "fallthrough"))

        blocks[b_idx]["successors"] = succs[:16]

    return blocks, edges


def build_function_cfg_summary(
    function_row: Mapping[str, Any],
    pcode_ops: Sequence[Mapping[str, Any]] | None,
    *,
    pcode_truncated: bool = False,
    extra_indirect_sites: Sequence[str] = (),
) -> dict[str, Any] | None:
    """Build a bounded basic-block / P-code CFG summary when P-code or CFG blocks exist."""
    explicit = _explicit_blocks_and_edges(function_row)
    if explicit is None and pcode_ops is None:
        return None

    effective_ops: list[Mapping[str, Any]] = list(pcode_ops or ())
    if explicit is not None:
        blocks, raw_edges, nested_ops = explicit
        if not effective_ops and nested_ops:
            effective_ops = nested_ops
    else:
        blocks, raw_edges = _pcode_blocks_and_edges(effective_ops)

    op_counts: dict[str, int] = {name: 0 for name in TRACKED_PCODE_OPS}
    indirect_sites: set[str] = {
        norm for site in extra_indirect_sites if (norm := canonical_va(site)) is not None
    }
    for op in effective_ops:
        mnemonic = str(op.get("mnemonic") or "").strip().upper()
        if not mnemonic:
            continue
        op_counts[mnemonic] = op_counts.get(mnemonic, 0) + 1
        if mnemonic == "CALLIND":
            site_va = canonical_va(op.get("address"))
            if site_va is not None:
                indirect_sites.add(site_va)

    seen_pair_edges: dict[tuple[str, str], str] = {}
    for src, dst, kind in raw_edges:
        seen_pair_edges.setdefault((src, dst), kind)

    block_count = len(blocks)
    edge_count = len(seen_pair_edges)
    cbranch_count = op_counts["CBRANCH"]
    if block_count > 0:
        cyclomatic = max(1, edge_count - block_count + 2, 1 + cbranch_count)
    else:
        cyclomatic = max(1, 1 + cbranch_count)

    ordered_edges = [
        {"from": src, "to": dst, "kind": seen_pair_edges[(src, dst)]}
        for (src, dst) in sorted(seen_pair_edges)
    ]
    sorted_indirect = sorted(indirect_sites, key=lambda item: (parse_va(item) or 0, item))
    blocks_truncated = max(0, block_count - MAX_CFG_BLOCKS)
    edges_truncated = max(0, edge_count - MAX_CFG_EDGES)

    return {
        "block_count": block_count,
        "edge_count": edge_count,
        "cyclomatic_complexity": cyclomatic,
        "pcode_op_count": len(effective_ops),
        "op_counts": dict(sorted(op_counts.items())),
        "indirect_call_count": len(sorted_indirect),
        "indirect_call_sites": sorted_indirect[:MAX_INDIRECT_SITES],
        "blocks": blocks[:MAX_CFG_BLOCKS],
        "edges": ordered_edges[:MAX_CFG_EDGES],
        "blocks_truncated": blocks_truncated,
        "edges_truncated": edges_truncated,
        "truncated": bool(pcode_truncated or blocks_truncated or edges_truncated),
    }
