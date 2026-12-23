"""What a component contract and its model must say about each other."""
from __future__ import annotations

from dataclasses import replace

import pytest

from appsec_review.lean.determination import vocabulary as V
from appsec_review.lean.determination.component import ComponentContract, ExternalAssumption
from appsec_review.lean.determination.identity import Dependency
from appsec_review.lean.determination.model import check_manifest
from appsec_review.lean.determination.proposition import used_assumptions
from appsec_review.lean.determination.vocabulary import DependencyKind as K
from tests.unit.lean_determination.examples import Target, sha


def generated(name: str, kind: V.AssumptionKind = V.AssumptionKind.LIBRARY_BEHAVIOR) -> ExternalAssumption:
    pin = Dependency(K.PROGRAM if kind is V.AssumptionKind.CONCURRENCY else K.LIBRARY, name, sha(name))
    return ExternalAssumption(name, kind, f"Said by {name}.", V.Guarantor.LIBRARY, "outside", V.FormalRole.AMBIENT,
                              None, V.AuthorKind.DETERMINISTIC, (), (pin,))


def test_a_statement_relies_only_on_what_its_function_can_run() -> None:
    threads = V.AssumptionKind.CONCURRENCY
    target = Target(scope=("parse", "read_u16", "serve"), generated=(
        ("serve", generated("library:unused")), ("read_u16", generated("library:called")),
        *((name, replace(generated(f"thread:{name}", threads), guarantor=V.Guarantor.CALLER))
          for name in ("parse", "read_u16"))))
    everywhere = replace(generated("settings"), kind=V.AssumptionKind.ENVIRONMENT,
                         describes=(Dependency(K.ENVIRONMENT, "settings", sha("settings")),))
    contract = replace(target.contract, assumptions=(target.assumption, everywhere))
    assert used_assumptions("parse", contract, target.manifest) == (
        "caller-length", "library:called", "settings", "thread:parse")
    assert used_assumptions("read_u16", contract, target.manifest) == (
        "library:called", "settings", "thread:read_u16")


def test_a_compiled_version_the_contract_does_not_tell_apart_is_refused() -> None:
    target = Target()
    contract = target.contract
    first = contract.functions[0]
    other = replace(contract, functions=(replace(first, unit="src/other.cpp"), *contract.functions[1:]))
    assert check_manifest(target.manifest, contract) == ()
    assert any("parse" in item for item in check_manifest(replace(target.manifest, contract=other.ref), other))
    with pytest.raises(ValueError, match="linkage_name"):
        ComponentContract.from_mapping(replace(contract, functions=(
            replace(first, unit="src/packet.cpp", linkage_name=None), *contract.functions[1:])).to_dict())


def test_an_interface_calls_only_functions_the_contract_lists() -> None:
    contract = Target().contract
    network = contract.interfaces[0]
    for wrong in (replace(network, calls=("serve",)), replace(network, interface_id="parse")):
        with pytest.raises(ValueError):
            ComponentContract.from_mapping(replace(contract, interfaces=(wrong,)).to_dict())
