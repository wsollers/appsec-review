"""The Smoke C++ contracts: every assumption is formal, tied to code and used, and every condition reads."""
from __future__ import annotations

import json
from pathlib import Path
import re

import pytest

from appsec_review.lean.determination import vocabulary as V
from appsec_review.lean.determination._fields import plain
from appsec_review.lean.determination.component import ComponentContract, ContractFunction
from appsec_review.lean.determination.expressions import Scope, condition, parameters_of, truth

ROOT = Path(__file__).resolve().parents[3]
CONTRACTS = {path.stem: ComponentContract.from_mapping(json.loads(path.read_text(encoding="utf-8")))
             for path in sorted((ROOT / "data/lean/components").glob("smoke-*.json"))}
EXPECTED = {
    "smoke-core": {"src/protocol.cpp", "src/util.c"},
    "smoke-udp": {"gameserver/src/udp_protocol.hpp"},
}
# The C++ parameters of each function that has a condition: a pointer, or an integer of that many bits.
# An overload that takes something else is listed under its function id.
SIGNATURES = {
    "StreamAssembler::StreamAssembler": "this_:Ptr",
    "StreamAssembler::~StreamAssembler": "this_:Ptr",
    "StreamAssembler::begin_frame": "this_:Ptr stream_id:32",
    "StreamAssembler::append_segment": "this_:Ptr seg:Ptr seg_len:64",
    "StreamAssembler::finalize_frame": "this_:Ptr",
    "strip_frame_padding": "frame:Ptr frame_len:64 out:Ptr out_cap:64",
    "format_wire_headers": "raw_list:Ptr out:Ptr out_cap:64",
    "frame_reset": "f:Ptr",
    "frame_fill": "f:Ptr src:Ptr n:64",
    "frame_tag": "f:Ptr value:32",
    "legacy_copy": "dst:Ptr src:Ptr len:64",
    "checked_tile_bytes": "cols:32 rows:32 stride:32 out:Ptr",
    "format_kv_header": "key:Ptr val:Ptr",
    "valid_flat_name": "name:Ptr",
    "studio_udp::read_be32": "p:Ptr",
    "studio_udp::write_be32": "p:Ptr v:32",
    "studio_udp::detail::rotr32": "x:32 n:32",
    "studio_udp::detail::hex_nibble": "c:8 out:Ptr",
    "studio_udp::detail::hex_decode_32": "hex:Ptr out:Ptr",
    "studio_udp::detail::parse_positive_int64": "text:Ptr out:Ptr",
    "studio_udp::hex_encode": "agg_result:Ptr data:Ptr len:64",
    "studio_udp::base64url_encode": "agg_result:Ptr input:Ptr",
    "studio_udp::base64url_decode": "input:Ptr out:Ptr",
    "studio_udp::sha256": "agg_result:Ptr data:Ptr len:64",
    "studio_udp.sha256:a89845ccaf": "agg_result:Ptr input:Ptr",
    "studio_udp::hmac_sha256": "agg_result:Ptr key:Ptr message:Ptr",
    "studio_udp::verify_session_ticket": "token:Ptr hmac_key:Ptr now_epoch_sec:64 out:Ptr",
    "studio_udp::pack_datagram": "agg_result:Ptr opcode:8 sequence:32 payload:Ptr",
    "studio_udp::unpack_datagram": "data:Ptr len:64 out:Ptr",
}
contracts = pytest.mark.parametrize("contract", [pytest.param(row, id=name) for name, row in CONTRACTS.items()])


def scope(function: ContractFunction) -> Scope:
    listed = SIGNATURES.get(function.function_id) or SIGNATURES[function.qualified_name]
    rows = (row.split(":") for row in listed.split())
    return Scope(tuple((parameter, f"BitVec {kind}" if kind.isdigit() else kind) for parameter, kind in rows))


def test_each_component_covers_its_sources() -> None:
    assert {name: {row.source_path for row in contract.functions} for name, contract in CONTRACTS.items()} == EXPECTED


@contracts
def test_every_assumption_is_formal_pinned_and_used(contract: ComponentContract) -> None:
    """An ambient or unpinned assumption would weigh on every finding, and an unused one supports none."""
    needed = {name for row in contract.functions for need in row.preconditions for name in need.assumption_ids}
    assert needed == {row.assumption_id for row in contract.assumptions}
    for row in contract.assumptions:
        assert row.formal_role is V.FormalRole.HYPOTHESIS and row.pinned and row.source_refs, row.assumption_id
        assert row.origin is V.AuthorKind.MODEL, row.assumption_id


@contracts
def test_every_condition_reads_and_can_hold(contract: ComponentContract) -> None:
    for function in contract.functions:
        terms = []
        for need in function.preconditions:
            assert need.lean_expr is not None, need.precondition_id
            if need.lean_expr != "allocations_succeed":
                term = condition(need.lean_expr, scope(function))
                assert parameters_of(term), need.precondition_id
                terms.append(term)
        for number, term in enumerate(terms):
            assert True in truth(term, terms[:number]), (function.function_id, number)


@contracts
def test_pointers_are_never_used_without_a_condition(contract: ComponentContract) -> None:
    """A pointer nobody describes makes every statement about its function false for want of an assumption."""
    for function in contract.functions:
        if function.qualified_name in SIGNATURES:
            here = scope(function)
            named = set().union(*(parameters_of(condition(need.lean_expr, here)) for need in function.preconditions
                                  if need.lean_expr != "allocations_succeed"))
            assert {name for name, kind in here.parameters if kind == "Ptr"} <= named, function.function_id


@contracts
def test_what_the_component_guarantees_can_be_restated_after_a_call(contract: ComponentContract) -> None:
    """Such a fact is to be proved, not assumed, so it may only be about the object the functions share."""
    own = {row.assumption_id for row in contract.assumptions if row.guarantor is V.Guarantor.COMPONENT_OWNER}
    for function in contract.functions:
        for need in function.preconditions:
            if own & set(need.assumption_ids):
                assert set(need.assumption_ids) <= own, need.precondition_id
                assert parameters_of(condition(need.lean_expr, scope(function))) == {"this_"}


@contracts
def test_nothing_private_is_published(contract: ComponentContract) -> None:
    assert not re.search(r"/home/|/mnt/|/runs/|[A-Z]:\\", json.dumps(plain(contract)))