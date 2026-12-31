"""The DDNet UDP contracts and the record of all functions in scope belong together."""
from __future__ import annotations

import json
from pathlib import Path
import re

import pytest

from appsec_review.lean.determination import vocabulary as V
from appsec_review.lean.determination._fields import plain
from appsec_review.lean.determination.component import ComponentContract

ROOT = Path(__file__).resolve().parents[3]
RECORD = json.loads((ROOT / "data/lean/ddnet/udp-functions-20.2.1.json").read_text(encoding="utf-8"))
CONTRACTS = {path.stem.removeprefix("ddnet-udp-").removesuffix("-20.2.1"):
             ComponentContract.from_mapping(json.loads(path.read_text(encoding="utf-8")))
             for path in sorted((ROOT / "data/lean/components").glob("ddnet-udp-*-20.2.1.json"))}
contracts = pytest.mark.parametrize("component", list(CONTRACTS))


def test_every_function_in_scope_has_a_model_or_a_reason() -> None:
    names = [row["function_id"] for row in RECORD["functions"]]
    assert len(names) == len(set(names)) == RECORD["total"]
    assert sum(row["translates"] for row in RECORD["functions"]) == RECORD["translated"]
    assert [row["function_id"] for row in RECORD["functions"] if not row["translates"] and not row.get("reason")] == []


@contracts
def test_a_contract_covers_exactly_the_recorded_functions_of_its_component(component: str) -> None:
    contract = CONTRACTS[component]
    assert plain(contract)["snapshot"] == RECORD["snapshot"]
    assert ({(row.function_id, row.linkage_name, row.source_path) for row in contract.functions}
            == {(row["function_id"], row["linkage_name"], row["source_path"])
                for row in RECORD["functions"] if row["component"] == component})


@contracts
def test_every_assumption_names_its_source_and_no_person_as_author(component: str) -> None:
    for row in CONTRACTS[component].assumptions:
        assert row.pinned, row.assumption_id
        # Some rows have no line of DDNet: what follows from C++ alone, and functions of an installed library.
        by_language = row.assumption_id.startswith(("OBJECT-", "REFERENCE-", "VALUE-"))
        installed = {pin.kind.value for pin in row.describes} == {"library"}
        assert row.source_refs or by_language or installed, row.assumption_id
        assert row.origin is V.AuthorKind.MODEL, row.assumption_id


@contracts
def test_a_contract_contains_no_path_of_the_machine_that_made_it(component: str) -> None:
    assert not re.search(r"/home/|/mnt/|/runs/|[A-Z]:\\", json.dumps(plain(CONTRACTS[component])))
