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
    "smoke-app": {"app/src/economy.cpp", "app/src/matchmaking.cpp"},
}
# The C++ parameters of each function that has a condition: a pointer, or an integer of that many bits.
# Functions that share a name are listed under their function ids.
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
    "anonymous-namespace-.apply_timeouts:193ab07174": "client:Ptr",
    "(anonymous namespace)::base64_decode_str": "agg_result:Ptr input:Ptr err_msg:Ptr",
    "(anonymous namespace)::extract_backend_error": "agg_result:Ptr body:Ptr fallback:Ptr",
    "anonymous-namespace-.hex_decode:c8b67a299a": "agg_result:Ptr hex:Ptr err_msg:Ptr",
    "anonymous-namespace-.hex_encode:6e995d383c": "agg_result:Ptr data:Ptr len:64",
    "(anonymous namespace)::hmac_sha256_raw": "agg_result:Ptr key:Ptr message:Ptr",
    "(anonymous namespace)::parse_json_object": "agg_result:Ptr req:Ptr",
    "(anonymous namespace)::read_int64": "val:Ptr err_msg:Ptr",
    "(anonymous namespace)::relay_economy_reply": "reply:Ptr res:Ptr missing_msg:Ptr conflict_fallback:Ptr",
    "anonymous-namespace-.storage_host:56c010c5a8": "agg_result:Ptr",
    "(anonymous namespace)::store_hmac_key": "agg_result:Ptr",
    "camera::compute_checkout_order": "agg_result:Ptr sku_id:Ptr quantity:64",
    "camera::compute_hmac_sha256_hex": "agg_result:Ptr key:Ptr message:Ptr",
    "camera::register_economy_routes": "server:Ptr require_subject:Ptr",
    "camera::verify_store_receipt":
        "agg_result:Ptr receipt_b64:Ptr signature_hex:Ptr expected_owner:Ptr hmac_key:Ptr now_epoch:64",
    "anonymous-namespace-.apply_timeouts:5efcdd4fb5": "client:Ptr",
    "(anonymous namespace)::base64url_encode": "agg_result:Ptr input:Ptr",
    "(anonymous namespace)::forward_get": "subject:Ptr backend_path:Ptr res:Ptr missing_msg:Ptr",
    "anonymous-namespace-.hex_decode:996c515340": "hex:Ptr out:Ptr",
    "anonymous-namespace-.hex_encode:fce4b7e308": "agg_result:Ptr data:Ptr len:64",
    "anonymous-namespace-.hex_nibble:5c466e326d": "c:8 out:Ptr",
    "(anonymous namespace)::is_supported_partner": "partner:Ptr",
    "(anonymous namespace)::optional_subject": "agg_result:Ptr req:Ptr require_subject:Ptr",
    "(anonymous namespace)::parse_json_body": "agg_result:Ptr req:Ptr",
    "(anonymous namespace)::parse_strict_epoch": "text:Ptr ts:Ptr",
    "(anonymous namespace)::relay_reply": "reply:Ptr res:Ptr missing_msg:Ptr",
    "anonymous-namespace-.storage_host:aca6b68722": "agg_result:Ptr",
    "(anonymous namespace)::ticket_hmac_key": "agg_result:Ptr",
    "(anonymous namespace)::url_encode": "agg_result:Ptr value:Ptr",
    "(anonymous namespace)::webhook_secret": "agg_result:Ptr",
    "(anonymous namespace)::with_query": "agg_result:Ptr base_path:Ptr params:Ptr",
    "camera::mint_session_ticket": "agg_result:Ptr owner:Ptr region:Ptr playlist:Ptr expires_at:64 hmac_key:Ptr",
    "camera::register_matchmaking_routes": "server:Ptr require_subject:Ptr",
    "camera::verify_partner_webhook": "timestamp_header:Ptr raw_body:Ptr signature_header:Ptr secret:Ptr now_epoch:64",
}
contracts = pytest.mark.parametrize("contract", [pytest.param(row, id=name) for name, row in CONTRACTS.items()])


def signature(function: ContractFunction) -> str | None:
    if re.fullmatch(r"camera\.register_\w+_routes\.-unnamed-\.operator:\w+", function.function_id):
        return "this_:Ptr req:Ptr res:Ptr"
    return SIGNATURES.get(function.function_id) or SIGNATURES.get(function.qualified_name)


def scope(function: ContractFunction) -> Scope:
    listed = signature(function)
    assert listed is not None, function.function_id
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
        if signature(function) is not None:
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